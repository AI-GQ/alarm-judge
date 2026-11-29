import base64
import json
import threading
import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile, status
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

import database
from auth import get_current_user
from core import templates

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


def _enrich_for_display(alarms: list[dict]) -> list[dict]:
    """从原始 JSON 解析出列表展示所需的 IOC 字段。"""
    for a in alarms:
        try:
            d = json.loads(a.get("data") or "{}")
        except (json.JSONDecodeError, TypeError):
            d = {}
        a["ioc_value"] = d.get("ioc_value")
        a["malicious_family"] = d.get("malicious_family")
        a["protocol"] = d.get("protocol")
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


@router.post("/tasks/import")
async def import_alarms(
    request: Request,
    files: list[UploadFile] = File(...),
    create_judge_tasks: bool = Form(False),
    user: str = Depends(get_current_user),
):
    alarms: list[tuple[dict, str]] = []
    filenames: list[str] = []
    errors: list[str] = []

    for f in files:
        content = await f.read()
        filename = f.filename or "unnamed"
        filenames.append(filename)
        try:
            text = content.decode("utf-8-sig")
            parsed = json.loads(text)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            errors.append(f"{filename}: 解析失败 ({exc})")
            continue

        items = parsed if isinstance(parsed, list) else [parsed]
        for item in items:
            if not isinstance(item, dict):
                errors.append(f"{filename}: 存在非对象条目，已跳过")
                continue
            alarms.append((extract_fields(item), json.dumps(item, ensure_ascii=False)))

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
    for fields, data_json in alarms:
        alarm_id = database.insert_alarm(task_id, str(uuid.uuid4()), fields, data_json)
        alarm_ids.append(alarm_id)
        try:
            alarm_items.append((alarm_id, json.loads(data_json)))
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
    try:
        payload = json.loads(alarm["data"])
    except json.JSONDecodeError:
        payload = {}
    alarm["payload"] = payload
    from embedding import alarm_type_of
    alarm["is_ioc"] = alarm_type_of(payload) == "ioc"
    if alarm["is_ioc"] and payload.get("payload"):
        try:
            raw = base64.b64decode(payload["payload"])
            alarm["payload_decoded_hex"] = raw.hex()
            alarm["payload_decoded_text"] = raw.decode("utf-8", errors="replace")
        except Exception:
            alarm["payload_decoded_hex"] = None
            alarm["payload_decoded_text"] = None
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
