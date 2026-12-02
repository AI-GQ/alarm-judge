"""告警接入：标准字段展示 + 字段映射规范化（alarm-ingest agent）。"""
import json
import os
import re
from datetime import datetime

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, JSONResponse

import database
from agentcompose import _call_agentcompose
from alarm_model import alarm_model
from auth import get_current_user
from core import templates
from log import get_logger

logger = get_logger("ingest")

router = APIRouter()

INGEST_PROJECT_ID = os.environ.get(
    "JUDGE_PROJECT_ID",
    "f492ccc6648cc2f2b5c87ae55461ab8d6a60192c09df35af7bca64bdf17020c6",
)
INGEST_AGENT_NAME = "alarm-ingest"


def build_standard_fields_prompt() -> str:
    """把标准字段清单格式化成给 LLM 的 prompt 片段。"""
    lines = ["标准字段清单："]
    for item in alarm_model:
        field = item.get("field", "")
        name = item.get("name", "")
        sample = item.get("sample", "")
        typ = item.get("type", "string")
        value = item.get("value", [])
        desc = f"- {field}：{name}"
        if typ == "enum" and value:
            desc += f"（枚举值：{'/'.join(value)}）"
        if sample:
            desc += f"（样例：{sample}）"
        lines.append(desc)
    return "\n".join(lines)


def build_prompt(samples: list) -> str:
    """构建字段映射 prompt：标准字段清单 + 多条原始样本。"""
    fields = build_standard_fields_prompt()
    samples_json = json.dumps(samples, ensure_ascii=False, indent=2)
    return (
        "请把下面原始告警样本的字段，映射到标准字段，输出结构化 JSON 映射规则。\n"
        "样本可能有多条，请综合所有样本出现的字段，生成一份完整、覆盖所有字段的映射规则。\n\n"
        f"{fields}\n\n"
        f"原始告警样本（共 {len(samples)} 条）：\n{samples_json}"
    )


def _parse_mapping(run: dict) -> dict:
    """从 run 详情解析映射结果（优先 resultJson.finalText）。"""
    result_json = run.get("resultJson", "")
    if result_json:
        try:
            wrapper = json.loads(result_json)
            final_text = wrapper.get("finalText", "")
            if final_text:
                return json.loads(final_text)
        except (json.JSONDecodeError, TypeError):
            pass
    return {}


def apply_mapping(raw: dict, mappings: list) -> dict:
    """用映射规则解析原始样本，返回标准字段值。"""
    out = {}
    for m in mappings:
        target = m.get("target")
        if not target:
            continue
        t = m.get("transform")
        sources = m.get("sources", [])
        if t == "direct":
            v = raw.get(sources[0]) if sources else None
        elif t == "concat":
            parts = [str(raw.get(s, "")) for s in sources]
            v = m.get("separator", "").join(parts)
        elif t == "enum_map":
            v = raw.get(sources[0]) if sources else None
            values = m.get("values", {})
            v = values.get(str(v), v)  # 查不到保留原始值
        else:
            v = None
        out[target] = v
    return out


@router.get("/ingest", response_class=HTMLResponse)
def ingest_page(request: Request, user: str = Depends(get_current_user)):
    return templates.TemplateResponse(
        "ingest.html",
        {"request": request, "username": user},
    )


@router.get("/ingest/standard-fields")
def standard_fields_endpoint(request: Request, user: str = Depends(get_current_user)):
    """返回标准字段清单（后端统一控制）。"""
    return JSONResponse(content={"ok": True, "fields": alarm_model})


# 原始值允许的安全字符（字母数字中文空格下划线点横杠）
_VALID_RAW_RE = re.compile(r"^[A-Za-z0-9一-鿿 _.-]+$")


@router.post("/ingest/normalize")
async def normalize_alarm(request: Request, user: str = Depends(get_current_user)):
    """导入原始样本（最多 10 条），调 alarm-ingest 生成映射规则，返回映射 + 解析结果。"""
    try:
        data = await request.json()
    except (json.JSONDecodeError, TypeError):
        return JSONResponse(status_code=400, content={"ok": False, "error": "请求体必须是 JSON"})
    samples = data.get("samples")
    if samples is None:
        sample = data.get("sample")
        samples = [sample] if isinstance(sample, dict) else []
    if not isinstance(samples, list):
        return JSONResponse(status_code=400, content={"ok": False, "error": "样本格式不对"})
    samples = [s for s in samples if isinstance(s, dict)][:10]
    if not samples:
        return JSONResponse(status_code=400, content={"ok": False, "error": "样本为空或格式不对"})
    # 样本字段并集（保持出现顺序）+ 每个字段的去重值
    sample_keys = []
    _seen = set()
    field_values = {}
    for _s in samples:
        for _k, _v in _s.items():
            if not _VALID_RAW_RE.fullmatch(str(_k)):
                continue
            if _k not in _seen:
                _seen.add(_k)
                sample_keys.append(_k)
            field_values.setdefault(_k, [])
            if _v not in field_values[_k]:
                field_values[_k].append(_v)

    logger.info("[ingest] 开始字段映射，样本数=%d", len(samples))
    try:
        prompt = build_prompt(samples)
        logger.info("[ingest] 请求模型，prompt 长度=%d，内容:\n%s", len(prompt), prompt)
        result = _call_agentcompose(
            "agentcompose.v2.RunService/RunAgent",
            {"projectId": INGEST_PROJECT_ID, "agentName": INGEST_AGENT_NAME, "prompt": prompt},
            timeout=600,
        )
        run = result.get("run", {})
        result_json = run.get("resultJson", "")
        logger.info("[ingest] 模型返回 resultJson（%d 字符）:\n%s", len(result_json), result_json)
        mapping = _parse_mapping(run)
        mappings = mapping.get("mappings", [])
        unmapped = mapping.get("unmapped", [])
        if not mappings:
            logger.warning("[ingest] 解析映射规则为空，resultJson 前 500: %s", result_json[:500])
        normalized = apply_mapping(samples[0], mappings)
        logger.info("[ingest] 字段映射完成，规则数=%d，未映射=%d", len(mappings), len(unmapped))
        return JSONResponse(content={
            "ok": True,
            "mappings": mappings,
            "unmapped": unmapped,
            "normalized": normalized,
            "sample_keys": sample_keys,
            "field_values": field_values,
            "sample_count": len(samples),
        })
    except Exception as exc:
        logger.error("[ingest] 字段映射失败: %s", exc)
        return JSONResponse(status_code=500, content={"ok": False, "error": "字段映射失败"})


@router.get("/ingest/strategies")
def list_strategies_endpoint(request: Request, user: str = Depends(get_current_user)):
    """列出所有范化策略。"""
    return JSONResponse(content={"ok": True, "strategies": database.list_ingest_strategies()})


_VALID_TARGETS = {item["field"] for item in alarm_model}
_VALID_TRANSFORMS = {"direct", "concat", "enum_map"}
_VALID_SEPARATORS = {"/", "|", "-"}
_MAX_FIELD_NAME = 100
_MAX_ENUM_VALUE = 5000
# 枚举字段的枚举值映射（field -> 枚举值集合）
_ENUM_VALUES = {item["field"]: set(item.get("value", [])) for item in alarm_model if item.get("type") == "enum"}


def _validate_strategy(mappings, sample_keys):
    """校验范化策略数据，返回 (是否合法, 错误信息)。"""
    if not isinstance(mappings, list):
        return False, "mappings 必须是数组"
    for i, m in enumerate(mappings, start=1):
        if not isinstance(m, dict):
            return False, f"第 {i} 条映射格式错误"
        target = m.get("target")
        transform = m.get("transform")
        sources = m.get("sources", [])
        if target and target not in _VALID_TARGETS:
            return False, f"第 {i} 条映射的 target「{target}」不是标准字段"
        if transform and transform not in _VALID_TRANSFORMS:
            return False, f"第 {i} 条映射的 transform「{transform}」非法"
        sep = m.get("separator")
        if sep not in (None, "") and sep not in _VALID_SEPARATORS:
            return False, f"第 {i} 条映射的 separator 只支持 / | - 三个分隔符"
        if not isinstance(sources, list):
            return False, f"第 {i} 条映射的 sources 必须是数组"
        for s in sources:
            if not _VALID_RAW_RE.fullmatch(str(s)):
                return False, f"第 {i} 条映射的 sources 字段名「{s}」含特殊字符"
            if len(str(s)) > _MAX_FIELD_NAME:
                return False, f"第 {i} 条映射的 sources 字段名过长"
        values = m.get("values")
        if values is not None:
            if not isinstance(values, dict):
                return False, f"第 {i} 条映射的 values 必须是对象"
            enum_vals = _ENUM_VALUES.get(target)
            for k, v in values.items():
                if not _VALID_RAW_RE.fullmatch(str(k)):
                    return False, f"第 {i} 条映射的原始值「{k}」含特殊字符"
                if len(str(k)) > _MAX_ENUM_VALUE or len(str(v)) > _MAX_ENUM_VALUE:
                    return False, f"第 {i} 条映射的 values 值过长"
                if enum_vals and str(v) not in enum_vals:
                    return False, f"第 {i} 条映射的标准值「{v}」不在 {target} 的枚举范围内"
    if not isinstance(sample_keys, list):
        return False, "sample_keys 必须是数组"
    for k in sample_keys:
        if not _VALID_RAW_RE.fullmatch(str(k)):
            return False, f"sample_keys 字段名「{k}」含特殊字符"
        if len(str(k)) > _MAX_FIELD_NAME:
            return False, "sample_keys 字段名过长"
    return True, ""


@router.post("/ingest/strategies")
async def create_strategy_endpoint(request: Request, user: str = Depends(get_current_user)):
    """保存范化策略（新增）。"""
    try:
        data = await request.json()
    except (json.JSONDecodeError, TypeError):
        return JSONResponse(status_code=400, content={"ok": False, "error": "请求体必须是 JSON"})
    name = (data.get("name") or "").strip()
    mappings = data.get("mappings", [])
    sample_keys = data.get("sample_keys", [])
    ok, err = _validate_strategy(mappings, sample_keys)
    if not ok:
        return JSONResponse(status_code=400, content={"ok": False, "error": err})
    created_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    if not name:
        name = f"策略-{created_at}"
    try:
        strategy_id = database.create_ingest_strategy(name, mappings, sample_keys, created_at)
        return JSONResponse(content={"ok": True, "id": strategy_id})
    except Exception as exc:
        logger.error("[ingest] 保存策略失败: %s", exc)
        return JSONResponse(status_code=500, content={"ok": False, "error": "保存策略失败"})


@router.put("/ingest/strategies/{strategy_id}")
async def update_strategy_endpoint(strategy_id: int, request: Request, user: str = Depends(get_current_user)):
    """更新范化策略（编辑）。"""
    try:
        data = await request.json()
    except (json.JSONDecodeError, TypeError):
        return JSONResponse(status_code=400, content={"ok": False, "error": "请求体必须是 JSON"})
    name = (data.get("name") or "").strip()
    mappings = data.get("mappings", [])
    sample_keys = data.get("sample_keys", [])
    ok, err = _validate_strategy(mappings, sample_keys)
    if not ok:
        return JSONResponse(status_code=400, content={"ok": False, "error": err})
    if not name:
        name = f"策略-{strategy_id}"
    try:
        database.update_ingest_strategy(strategy_id, name, mappings, sample_keys)
        return JSONResponse(content={"ok": True})
    except Exception as exc:
        logger.error("[ingest] 更新策略失败 id=%s: %s", strategy_id, exc)
        return JSONResponse(status_code=500, content={"ok": False, "error": "更新策略失败"})


@router.delete("/ingest/strategies/{strategy_id}")
def delete_strategy_endpoint(strategy_id: int, request: Request, user: str = Depends(get_current_user)):
    """删除范化策略。"""
    try:
        database.delete_ingest_strategy(strategy_id)
        return JSONResponse(content={"ok": True})
    except Exception as exc:
        logger.error("[ingest] 删除策略失败 id=%s: %s", strategy_id, exc)
        return JSONResponse(status_code=500, content={"ok": False, "error": "删除策略失败"})
