"""告警字段向量计算：根据聚合策略，对启用的文本字段调用 embedding 模型算向量。"""
import os

from openai import OpenAI

import database
from log import get_logger

logger = get_logger("embedding")

EMBEDDING_API_KEY = os.environ.get("EMBEDDING_API_KEY", "")
EMBEDDING_BASE_URL = os.environ.get("EMBEDDING_BASE_URL", "")
EMBEDDING_MODEL = os.environ.get("EMBEDDING_MODEL", "qwen3.7-text-embedding")
EMBEDDING_DIMENSIONS = int(os.environ.get("EMBEDDING_DIMENSIONS", "1024"))
MAX_TEXT_LEN = 60000  # 截断，避免超长文本超出模型 token 限制

_client = None


def _get_client():
    global _client
    if _client is None:
        _client = OpenAI(api_key=EMBEDDING_API_KEY, base_url=EMBEDDING_BASE_URL)
    return _client


def embed_text(text: str) -> list[float]:
    """计算单条文本的 embedding 向量；失败或未配置返回空列表。"""
    if not EMBEDDING_API_KEY or not EMBEDDING_BASE_URL:
        logger.warning("[embed] API 未配置，跳过")
        return []
    if not text or not str(text).strip():
        return []
    try:
        completion = _get_client().embeddings.create(
            model=EMBEDDING_MODEL,
            input=str(text)[:MAX_TEXT_LEN],
            dimensions=EMBEDDING_DIMENSIONS,
            encoding_format="float",
        )
        vector = list(completion.data[0].embedding)
        logger.info("[embed] 成功，维度=%d，文本长度=%d", len(vector), len(str(text)))
        return vector
    except Exception as exc:
        logger.error("[embed] 失败: %s，文本前120=%s", exc, str(text)[:120])
        return []


def alarm_type_of(alarm_data: dict) -> str:
    """判断告警类型：webattack / ioc / 空。兼容数字枚举/英文/中文 category。"""
    category = alarm_data.get("category")
    if isinstance(category, int):
        category = {0: "ids", 1: "webattack", 2: "webshell", 3: "ioc"}.get(category, "")
    elif isinstance(category, str) and category.strip().isdigit():
        category = {0: "ids", 1: "webattack", 2: "webshell", 3: "ioc"}.get(int(category.strip()), "")
    category = (category or "").strip().lower()
    if category in ("skyeye_webattack", "webattack", "web攻击"):
        return "webattack"
    if category in ("skyeye_ioc", "ioc", "ioc告警"):
        return "ioc"
    return ""


def compute_alarm_embeddings(alarm_id: int, alarm_data: dict) -> None:
    """根据聚合策略，对启用的文本字段计算向量并保存。"""
    alarm_type = alarm_type_of(alarm_data)
    if not alarm_type:
        logger.warning("[embed] alarm_id=%s 类型未知，跳过", alarm_id)
        return
    logger.info("[embed] alarm_id=%s type=%s 开始计算向量", alarm_id, alarm_type)
    strategies = database.list_aggregation_strategies(alarm_type)
    for s in strategies:
        if s["field_type"] != "text" or not s.get("enabled"):
            continue
        field_name = s["field_name"]
        value = alarm_data.get(field_name)
        if not value:
            logger.info("[embed] alarm_id=%s 字段 %s 为空，跳过", alarm_id, field_name)
            continue
        vector = embed_text(value)
        if vector:
            database.save_alarm_embedding(alarm_id, field_name, vector)
            logger.info("[embed] alarm_id=%s 字段 %s 向量已保存", alarm_id, field_name)
        else:
            logger.warning("[embed] alarm_id=%s 字段 %s 向量为空（embedding 失败）", alarm_id, field_name)


def batch_embed_alarms(alarm_items):
    """后台批量计算向量。alarm_items: [(alarm_id, alarm_data), ...]"""
    for alarm_id, alarm_data in alarm_items:
        try:
            compute_alarm_embeddings(alarm_id, alarm_data)
        except Exception:
            pass
