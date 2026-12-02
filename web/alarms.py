from __future__ import annotations

import base64
import json
import re
import threading
import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile, status
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

import database
from auth import get_current_user
from core import templates
from ingest import apply_mapping
from log import get_logger

logger = get_logger("alarms")

router = APIRouter()

LIST_FIELDS = [
    "sip", "sport", "dip", "dport", "host", "vuln_type", "vuln_name",
    "req_method", "uri", "file_name", "status_code", "category", "last_access_time",
]


def extract_fields(d: dict) -> dict:
    fields = {k: d.get(k) for k in LIST_FIELDS}
    if not fields.get("vuln_name"):
        fields["vuln_name"] = d.get("threat_name")
    return fields


def _attach_latest_judgements(alarms: list[dict]) -> list[dict]:
    """给告警列表附上最新的研判状态和结论。"""
    judgements = database.get_latest_judgements([a["id"] for a in alarms])
    for a in alarms:
        j = judgements.get(a["id"])
        if j is None:
            a["judge_status"] = "未研判"
            a["judge_conclusion"] = None
            a["judge_result"] = None
        else:
            a["judge_status"] = j["status"]
            a["judge_conclusion"] = j.get("alert_conclusion")
            a["judge_result"] = j.get("behavioral_result")
    return alarms


def _parse_standard_fields(alarm: dict) -> dict:
    """优先从 normalized 读取标准字段，旧数据 fallback 到原始 data。"""
    for key in ("normalized", "data"):
        raw = alarm.get(key)
        if not raw:
            continue
        try:
            d = json.loads(raw)
            if isinstance(d, dict) and d:
                return d
        except (json.JSONDecodeError, TypeError):
            continue
    return {}


def _is_base64_payload(s: str) -> bool:
    """判断 payload 是否为纯 base64 字符串（否则视为 hexdump 等原文格式）。"""
    t = (s or "").strip()
    return len(t) >= 8 and re.fullmatch(r"[A-Za-z0-9+/=]+", t) is not None


def _parse_hexdump(text: str) -> bytes | None:
    """解析 hexdump 文本（偏移 + 十六进制字节 + 可选 ASCII 列）还原原始字节；非 hexdump 返回 None。"""
    out = bytearray()
    matched = False
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        # 行首必须是偏移地址（4-16 位 hex 后跟冒号/竖线/空格）
        m = re.match(r"^[0-9a-fA-F]{4,16}\s*[:|]\s*", line) or re.match(r"^[0-9a-fA-F]{4,16}\s+", line)
        if not m:
            continue
        line = line[m.end():]
        # 只提取开头的连续十六进制字节对（每字节后跟空格，最多 16 字节），忽略右侧 ASCII 列
        hex_part = re.match(r"(?:[0-9a-fA-F]{2}\s+){1,16}", line)
        if hex_part:
            for hb in re.findall(r"[0-9a-fA-F]{2}", hex_part.group(0)):
                out.append(int(hb, 16))
                matched = True
    return bytes(out) if matched else None


def _payload_to_bytes(payload_val) -> bytes | None:
    """把 payload 统一解析成原始字节：base64 解码 / hexdump 还原 / 明文按 utf-8 编码。"""
    s = str(payload_val)
    if _is_base64_payload(s):
        try:
            return base64.b64decode(s)
        except Exception:
            pass
    raw = _parse_hexdump(s)
    if raw is not None:
        return raw
    # 某些数据源把 hexdump 作为 JSON 字符串存储（外层双引号 + \n 转义），先反序列化再解析
    try:
        decoded = json.loads(s)
        if isinstance(decoded, str):
            raw = _parse_hexdump(decoded)
            if raw is not None:
                return raw
    except (json.JSONDecodeError, TypeError):
        pass
    return s.encode("utf-8", errors="replace")


MAX_HEXDUMP_BYTES = 64 * 1024


def _to_hexdump_view(data: bytes):
    """把字节转成 hexdump 三列视图，超 64KB 截断，返回 (行列表, 是否截断)。"""
    truncated = len(data) > MAX_HEXDUMP_BYTES
    if truncated:
        data = data[:MAX_HEXDUMP_BYTES]
    lines = []
    for i in range(0, len(data), 16):
        chunk = data[i:i + 16]
        first = " ".join(f"{b:02X}" for b in chunk[:8])
        second = " ".join(f"{b:02X}" for b in chunk[8:])
        hex_part = (first + "  " + second) if second else first
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append({"offset": f"{i:08X}", "hex": hex_part, "ascii": ascii_part})
    return lines, truncated


def _enrich_for_display(alarms: list[dict]) -> list[dict]:
    """把标准字段（优先 normalized，fallback 原始 data）合并到告警对象供列表展示。"""
    for a in alarms:
        d = _parse_standard_fields(a)
        for k, v in d.items():
            if v not in (None, ""):
                a[k] = v
    return alarms


def _process_import(task_id: int, alarm_items: list, judge_enabled: bool):
    """入库后的串行流程：算向量 → 归组 → 研判（分阶段）。"""
    from embedding import alarm_type_of, compute_alarm_embeddings
    from similarity import group_similar_alarms
    # ① 算向量
    for alarm_id, alarm_data in alarm_items:
        try:
            compute_alarm_embeddings(alarm_id, alarm_data)
        except Exception:
            pass
    # ② 归组
    for alarm_id, alarm_data in alarm_items:
        try:
            alarm_type = alarm_type_of(alarm_data)
            if alarm_type:
                group_similar_alarms(alarm_id, alarm_data, alarm_type, task_id)
            else:
                # 未知类型也自建组，保证每条告警都走归组流程
                database.update_alarm_similar_group(alarm_id, alarm_id)
        except Exception:
            pass
    # ③ 研判（分阶段：先组长、后组员复用）
    if judge_enabled:
        alarm_ids = [aid for aid, _ in alarm_items]
        from judge import batch_judge_staged
        batch_judge_staged(task_id, alarm_ids)


@router.get("/tasks", response_class=HTMLResponse)
def tasks_page(request: Request, user: str = Depends(get_current_user)):
    tasks = database.list_tasks()
    flash = request.session.pop("flash", None)
    return templates.TemplateResponse(
        "tasks.html",
        {"request": request, "username": user, "tasks": tasks, "flash": flash},
    )


MAX_FILES = 10
MAX_FILE_BYTES = 10 * 1024 * 1024  # 10MB
MAX_ITEMS_PER_FILE = 10000


@router.post("/tasks/import")
async def import_alarms(
    request: Request,
    files: list[UploadFile] = File(...),
    create_judge_tasks: bool = Form(False),
    strategy_id: str = Form(...),
    user: str = Depends(get_current_user),
):
    logger.info("[import] 接收范化策略 strategy_id=%s, create_judge_tasks=%s", strategy_id, create_judge_tasks)
    if len(files) > MAX_FILES:
        return JSONResponse(status_code=413, content={"ok": False, "error": f"最多上传 {MAX_FILES} 个文件"})
    # 获取范化策略映射规则
    mappings: list = []
    try:
        strategy = database.get_ingest_strategy(int(strategy_id))
    except (TypeError, ValueError):
        strategy = None
    if strategy is None:
        logger.warning("[import] 范化策略不存在 strategy_id=%s，将按原始字段入库", strategy_id)
    else:
        mappings = strategy.get("mappings", []) or []
        logger.info("[import] 加载范化策略「%s」，映射规则 %d 条", strategy.get("name"), len(mappings))

    alarms: list[tuple[dict, str, str | None]] = []
    filenames: list[str] = []
    errors: list[str] = []

    for f in files:
        filename = f.filename or "unnamed"
        content = b""
        while True:
            chunk = await f.read(1024 * 1024)
            if not chunk:
                break
            content += chunk
            if len(content) > MAX_FILE_BYTES:
                return JSONResponse(status_code=413, content={"ok": False, "error": f"{filename} 文件超过 {MAX_FILE_BYTES // (1024 * 1024)}MB"})
        filenames.append(filename)
        try:
            text = content.decode("utf-8-sig")
            parsed = json.loads(text)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            errors.append(f"{filename}: 解析失败 ({exc})")
            continue

        items = parsed if isinstance(parsed, list) else [parsed]
        if len(items) > MAX_ITEMS_PER_FILE:
            return JSONResponse(status_code=413, content={"ok": False, "error": f"{filename} 条目数量超过 {MAX_ITEMS_PER_FILE}"})
        for item in items:
            if not isinstance(item, dict):
                errors.append(f"{filename}: 存在非对象条目，已跳过")
                continue
            # 按范化策略映射为标准字段
            normalized_json = None
            if mappings:
                normalized = apply_mapping(item, mappings)
                normalized = {k: v for k, v in normalized.items() if v not in (None, "")}
                if normalized:
                    normalized_json = json.dumps(normalized, ensure_ascii=False)
            alarms.append((extract_fields(item), json.dumps(item, ensure_ascii=False), normalized_json))

    if errors and not alarms:
        task_status = "failed"
    elif errors:
        task_status = "partial"
    else:
        task_status = "success"

    task_uuid = str(uuid.uuid4())
    task_id = database.create_import_task(
        task_uuid=task_uuid,
        filenames_json=json.dumps(filenames, ensure_ascii=False),
        file_count=len(filenames),
        alarm_count=len(alarms),
        status=task_status,
        error_json=json.dumps(errors, ensure_ascii=False) if errors else None,
        created_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        judge_enabled=1 if create_judge_tasks else 0,
        judge_total=len(alarms),
    )

    alarm_ids = []
    alarm_items = []
    for fields, data_json, normalized_json in alarms:
        alarm_id = database.insert_alarm(task_id, str(uuid.uuid4()), fields, data_json, normalized_json)
        alarm_ids.append(alarm_id)
        standard_json = normalized_json or data_json
        try:
            alarm_items.append((alarm_id, json.loads(standard_json)))
        except (json.JSONDecodeError, TypeError):
            pass

    # 串行后台流程：算向量 → 归组 → 研判（分阶段）
    if alarm_items:
        threading.Thread(
            target=_process_import,
            args=(task_id, alarm_items, create_judge_tasks),
            daemon=True,
        ).start()

    request.session["flash"] = (
        f"导入完成：{len(filenames)} 个文件，{len(alarms)} 条告警"
        + (f"，{len(errors)} 个错误" if errors else "")
    )
    return RedirectResponse(url="/tasks", status_code=status.HTTP_302_FOUND)


@router.get("/tasks/{task_id}", response_class=HTMLResponse)
def task_detail(request: Request, task_id: int, user: str = Depends(get_current_user)):
    task = database.get_task(task_id)
    if task is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="任务不存在")
    alarms = _enrich_for_display(_attach_latest_judgements(database.list_alarms(task_id=task_id)))
    groups = database.get_similar_groups(task_id)
    from events import is_valid_event
    for g in groups:
        leader_judgement = database.get_latest_judgement(g["leader"]["id"])
        if leader_judgement:
            g["leader"]["judge_conclusion"] = leader_judgement.get("alert_conclusion")
            g["leader"]["judge_result"] = leader_judgement.get("behavioral_result")
        else:
            g["leader"]["judge_conclusion"] = None
            g["leader"]["judge_result"] = None
        g["is_valid_event"] = (
            leader_judgement is not None
            and leader_judgement.get("status") == "success"
            and is_valid_event(g["leader"]["judge_conclusion"], g["leader"]["judge_result"])
        )
    total = len(alarms)
    group_count = len(groups)
    valid_event_count = sum(1 for g in groups if g["is_valid_event"])
    aggregation_ratio = round(group_count / total * 100, 1) if total > 0 else 0.0
    events = database.list_events(task_id)
    task["filenames_list"] = json.loads(task["filenames"]) if task["filenames"] else []
    task["errors_list"] = json.loads(task["error"]) if task["error"] else []
    return templates.TemplateResponse(
        "task_detail.html",
        {
            "request": request,
            "username": user,
            "task": task,
            "alarms": alarms,
            "groups": groups,
            "events": events,
            "aggregation_ratio": aggregation_ratio,
            "group_count": group_count,
            "alarm_count": total,
            "valid_event_count": valid_event_count,
        },
    )


@router.get("/alarms", response_class=HTMLResponse)
def all_alarms(request: Request, user: str = Depends(get_current_user)):
    alarms = _enrich_for_display(_attach_latest_judgements(database.list_alarms()))
    return templates.TemplateResponse(
        "alarms.html",
        {"request": request, "username": user, "alarms": alarms},
    )


@router.get("/alarms/{alarm_id}", response_class=HTMLResponse)
def alarm_detail(request: Request, alarm_id: int, user: str = Depends(get_current_user)):
    alarm = database.get_alarm(alarm_id)
    if alarm is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="告警不存在")
    standard_payload = _parse_standard_fields(alarm)
    alarm["payload"] = standard_payload
    # 标准字段展示列表（有值字段 + 中文名，按 alarm_model 顺序，排除大字段走下方详细卡片）
    from alarm_model import alarm_model
    large_fields = {
        "payload", "req_header", "req_body", "req_param", "rsp_header", "rsp_body",
        "file_content", "mail_info", "vuln_desc", "vuln_harm", "vuln_solution",
    }
    name_map = {item.get("field"): item.get("name", item.get("field")) for item in alarm_model}
    # 展示顺序：先按用户指定顺序，后续按含义分组
    field_order = [
        "last_access_time", "first_access_time",
        "attacker", "victim",
        "sip", "dip", "sport", "dport", "src_mac", "dst_mac",
        "threat_name",
        "rule_id", "ioc_value",
        "alarm_level", "attack_result",
        "protocol", "application",
        "category",
        "confidence", "attack_count",
        "alarm_type", "kill_chain", "attack_method", "attack_campaign", "malicious_family", "att_ck",
        "uri", "host", "cookie", "agent", "referer", "xff", "http_status", "req_method",
        "rule_key", "rule_version", "ioc_source", "nid",
        "vuln_name", "vuln_type", "vuln_release", "affected_system", "code_language", "site_app", "cnnvd", "cve_id",
        "file_name", "file_md5", "file_path", "file_size", "file_dir",
        "addressee", "addresser", "cc", "attachment", "subject",
        "serial_num", "source_ip", "company",
        "is_white", "alarm_tag", "asset_ip", "asset_name", "asset_group", "asset_tag",
        "attacker_location", "attacker_asset", "victim_location", "victim_asset",
        "specialist", "username", "password",
    ]
    alarm_id_value = standard_payload.get("alarm_id")
    standard_fields = []
    seen = set()
    for field in field_order:
        if field in large_fields or field in seen:
            continue
        seen.add(field)
        val = standard_payload.get(field)
        if val not in (None, ""):
            standard_fields.append({"field": field, "name": name_map.get(field, field), "value": val})
    # 兜底：顺序未覆盖的字段按 alarm_model 原顺序追加
    for item in alarm_model:
        field = item.get("field")
        if field == "alarm_id" or field in large_fields or field in seen:
            continue
        seen.add(field)
        val = standard_payload.get(field)
        if val not in (None, ""):
            standard_fields.append({"field": field, "name": item.get("name", field), "value": val})
    alarm["standard_fields"] = standard_fields
    alarm["alarm_id_value"] = alarm_id_value
    # payload 处理：统一解析成原始字节，生成 hexdump 三列视图（偏移 + 十六进制 + ASCII）
    payload_val = standard_payload.get("payload")
    if payload_val:
        data = _payload_to_bytes(payload_val)
        if data is not None:
            alarm["payload_hexdump"], alarm["payload_truncated"] = _to_hexdump_view(data)
    # 根据来源决定返回链接：从告警列表进入返回列表，从任务详情进入返回任务
    referer = request.headers.get("referer", "")
    if "/tasks/" in referer:
        alarm["back_url"] = f"/tasks/{alarm['task_id']}"
        alarm["back_label"] = "返回任务"
    else:
        alarm["back_url"] = "/alarms"
        alarm["back_label"] = "返回列表"
    auto_judge = request.query_params.get("judge") == "1"
    judgement = database.get_latest_judgement(alarm_id)
    return templates.TemplateResponse(
        "alarm_detail.html",
        {"request": request, "username": user, "alarm": alarm, "auto_judge": auto_judge, "judgement": judgement},
    )


@router.get("/alarms/{alarm_id}/raw")
def alarm_raw(request: Request, alarm_id: int, user: str = Depends(get_current_user)):
    alarm = database.get_alarm(alarm_id)
    if alarm is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="告警不存在")
    try:
        data = json.loads(alarm["data"])
    except json.JSONDecodeError:
        data = {"_raw": alarm["data"]}
    return JSONResponse(content=data)
