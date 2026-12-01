"""事件归纳：相似组研判完成后，对有效事件构建请求体、推送 agent-compose 并轮询结果入库。"""
import json
import os
import time
import urllib.request
from datetime import datetime

import database
from agentcompose import AGENT_COMPOSE_URL, _call_agentcompose
from log import get_logger

logger = get_logger("events")

EVENT_PROJECT_ID = os.environ.get(
    "JUDGE_PROJECT_ID",
    "f492ccc6648cc2f2b5c87ae55461ab8d6a60192c09df35af7bca64bdf17020c6",
)
EVENT_AGENT_NAME = "event"
EVENT_TRIGGER_ID = "alarm-event-summary"
WEBHOOK_TOPIC = "webhook.alarm.event"
WEBHOOK_TOKEN = os.environ.get("WEBHOOK_TOKEN", "")


def is_valid_event(conclusion, result):
    """有效事件：剔除「结论=无效」和「结论=有效 且 结果=失败」。"""
    if conclusion == "无效":
        return False
    if conclusion == "有效" and result == "失败":
        return False
    return True


def build_event_payload(group: dict) -> dict:
    """构建事件归纳请求体：公共部分取组长，alarms 列表取组内每条告警研判数据。"""
    leader = group["leader"]
    leader_id = leader["id"]
    alarm_ids = [leader_id] + [m["id"] for m in group["members"]]
    judgements = database.get_group_alarm_judgements(leader_id)
    leader_judgement = judgements.get(leader_id) or {}
    leader_alarm = database.get_alarm(leader_id)
    leader_payload = database.parse_standard_fields(leader_alarm) if leader_alarm else {}

    alarms = []
    for aid in alarm_ids:
        j = judgements.get(aid)
        if j:
            alarms.append({
                "detailed_analysis": j.get("detailed_analysis"),
                "analysis": j.get("analysis"),
                "advice": j.get("advice") or [],
            })
    return {
        "threat_name": leader_payload.get("threat_name"),
        "result": leader_payload.get("attack_result"),
        "alert_conclusion": leader_judgement.get("alert_conclusion"),
        "behavioral_result": leader_judgement.get("behavioral_result"),
        "alarms": alarms,
    }


def _post_webhook(payload: dict) -> str:
    """推送事件到 agent-compose webhook，返回 event_id。"""
    url = f"{AGENT_COMPOSE_URL}/api/webhooks/{WEBHOOK_TOPIC}"
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if WEBHOOK_TOKEN:
        headers["X-WEBHOOK-TOKEN"] = WEBHOOK_TOKEN
    req = urllib.request.Request(url, data=data, headers=headers)
    with urllib.request.urlopen(req, timeout=60) as resp:
        body = json.loads(resp.read().decode("utf-8"))
    return body.get("event_id", "")


def _poll_result(event_id: str, timeout: int = 180):
    """轮询该事件触发的 scheduler run，返回 result_json（dict 或 None）。"""
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            runs = _call_agentcompose(
                "agentcompose.v2.ProjectService/ListSchedulerRuns",
                {
                    "project": {"projectId": EVENT_PROJECT_ID},
                    "agentName": EVENT_AGENT_NAME,
                    "triggerId": EVENT_TRIGGER_ID,
                    "limit": 10,
                },
                timeout=30,
            )
            for run in runs.get("runs", []):
                payload_json = run.get("payloadJson", "") or ""
                if event_id and event_id not in payload_json:
                    continue
                status = run.get("status", "")
                if status == "SCHEDULER_RUN_STATUS_SUCCEEDED":
                    return json.loads(run.get("resultJson", "") or "{}")
                if status in (
                    "SCHEDULER_RUN_STATUS_FAILED",
                    "SCHEDULER_RUN_STATUS_CANCELED",
                    "SCHEDULER_RUN_STATUS_SKIPPED",
                ):
                    return None
        except Exception:
            pass
        time.sleep(3)
    return None


def generate_events(task_id: int) -> None:
    """研判完成后，为有效事件生成归纳（推 webhook + 轮询 + 入库）。"""
    groups = database.get_similar_groups(task_id)
    for g in groups:
        leader_id = g["leader"]["id"]
        leader_judgement = database.get_latest_judgement(leader_id)
        if leader_judgement is None or leader_judgement["status"] != "success":
            continue
        conclusion = leader_judgement.get("alert_conclusion")
        result = leader_judgement.get("behavioral_result")
        if not is_valid_event(conclusion, result):
            continue

        event_id = database.create_event(
            task_id, leader_id, 1, "running",
            datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        )
        logger.info("[event group=%s] 开始事件归纳", leader_id)
        try:
            payload = build_event_payload(g)
            webhook_event_id = _post_webhook(payload)
            result = _poll_result(webhook_event_id)
            if result and result.get("ok"):
                summary = result.get("summary") or {}
                database.update_event(
                    event_id, status="success",
                    title=summary.get("event_title"),
                    severity=summary.get("severity"),
                    summary=summary.get("event_summary"),
                    advice=summary.get("advice"),
                    result_json=json.dumps(result, ensure_ascii=False),
                )
                logger.info("[event group=%s] 事件归纳完成: %s", leader_id, summary.get("event_title"))
            else:
                database.update_event(event_id, status="failed", error="事件归纳超时或失败")
        except Exception as exc:
            logger.error("[event group=%s] 事件生成失败: %s", leader_id, exc)
            database.update_event(event_id, status="failed", error=str(exc))
