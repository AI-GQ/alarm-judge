"""告警字段向量计算：根据聚合策略，对启用的文本字段调用 embedding 模型算向量。"""
import os

from openai import OpenAI

import database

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
        return list(completion.data[0].embedding)
    except Exception:
        return []


def alarm_type_of(alarm_data: dict) -> str:
    """判断告警类型：webattack / ioc / 空。兼容数字枚举 category（0=IDS、1=Web攻击、2=Webshell、3=IOC）。"""
    category = alarm_data.get("category")
    if isinstance(category, int):
        category = {0: "ids", 1: "webattack", 2: "webshell", 3: "ioc"}.get(category, "")
    elif isinstance(category, str) and category.strip().isdigit():
        category = {0: "ids", 1: "webattack", 2: "webshell", 3: "ioc"}.get(int(category.strip()), "")
    category = (category or "").lower()
    if category in ("skyeye_webattack", "webattack"):
        return "webattack"
    if category in ("skyeye_ioc", "ioc"):
        return "ioc"
    return ""


def compute_alarm_embeddings(alarm_id: int, alarm_data: dict) -> None:
    """根据聚合策略，对启用的文本字段计算向量并保存。"""
    alarm_type = alarm_type_of(alarm_data)
    if not alarm_type:
        return
    strategies = database.list_aggregation_strategies(alarm_type)
    for s in strategies:
        if s["field_type"] != "text" or not s.get("enabled"):
            continue
        value = alarm_data.get(s["field_name"])
        if not value:
            continue
        vector = embed_text(value)
        if vector:
            database.save_alarm_embedding(alarm_id, s["field_name"], vector)


def batch_embed_alarms(alarm_items):
    """后台批量计算向量。alarm_items: [(alarm_id, alarm_data), ...]"""
    for alarm_id, alarm_data in alarm_items:
        try:
            compute_alarm_embeddings(alarm_id, alarm_data)
        except Exception:
            pass
