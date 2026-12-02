import json
import os
import re
import threading
import time
from datetime import datetime

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import JSONResponse, StreamingResponse

import database
from agentcompose import AGENT_COMPOSE_URL, _call_agentcompose
from auth import get_current_user
from log import get_logger

logger = get_logger("judge")

router = APIRouter()

JUDGE_PROJECT_ID = os.environ.get(
    "JUDGE_PROJECT_ID",
    "f492ccc6648cc2f2b5c87ae55461ab8d6a60192c09df35af7bca64bdf17020c6",
)
JUDGE_AGENT_NAME = "judge"


def _extract_last_json(text: str):
    """提取文本末尾最后一个完整 JSON 对象（agent 最终结论通常在输出末尾）。

    从末尾的 } 往前逐个试 { 位置，用 json.loads 验证，能正确跳过字符串内部的 { } 和嵌套对象。
    """
    end = text.rfind("}")
    if end == -1:
        return None
    start = end
    while start >= 0:
        if text[start] == "{":
            candidate = text[start:end + 1]
            try:
                return json.loads(candidate)
            except (json.JSONDecodeError, TypeError):
                pass
        start -= 1
    return None


def _parse_agent_json(output: str):
    """从 agent 输出里提取研判结论 JSON（容错处理 markdown 代码块、末尾 JSON 等）。"""
    text = (output or "").strip()
    if not text:
        return {"raw_output": ""}
    # 直接解析
    try:
        return json.loads(text)
    except (json.JSONDecodeError, TypeError):
        pass
    # 优先提取末尾最后一个完整 JSON（研判结论在末尾，避免误匹配思考过程中引用的代码块）
    last = _extract_last_json(text)
    if last is not None:
        return last
    # 提取 ```json ... ``` 代码块
    m = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL)
    if m:
        try:
            return json.loads(m.group(1))
        except (json.JSONDecodeError, TypeError):
            pass
    # 提取第一个 { ... } 块（兜底）
    m = re.search(r"\{.*\}", text, re.DOTALL)
    if m:
        try:
            return json.loads(m.group(0))
        except (json.JSONDecodeError, TypeError):
            pass
    return {"raw_output": text}


def _run_conclusion(run: dict):
    """从 run 详情提取研判结论：从 output 末尾提取 JSON。

    RunAgent 的 run.resultJson 存的是 scheduler.agent 原始返回（含 finalText 等），
    不是研判结论，故只从 output 解析。
    """
    return _parse_agent_json(run.get("output", ""))


def judge_alarm(alarm_data: dict, alarm_id=None):
    """对一条告警调用 judge agent 研判，返回 (研判结论, run_id)。"""
    alarm_json = json.dumps(alarm_data, ensure_ascii=False)
    logger.info("[alarm_id=%s] 研判开始: threat_name=%s", alarm_id, alarm_data.get("threat_name"))
    logger.info("[alarm_id=%s] 研判告警字段(前500): %s", alarm_id, alarm_json[:500])
    result = _call_agentcompose(
        "agentcompose.v2.RunService/RunAgent",
        {
            "projectId": JUDGE_PROJECT_ID,
            "agentName": JUDGE_AGENT_NAME,
            "prompt": "请研判以下安全告警，输出结构化 JSON 结论：" + alarm_json,
        },
        timeout=600,
    )
    run = result.get("run", {})
    run_id = (run.get("summary") or {}).get("runId")
    output = run.get("output", "")
    logger.info(
        "[alarm_id=%s] agent 原始 output (%d 字符):\n  [前800] %s\n  [后500] %s",
        alarm_id, len(output), output[:800], output[-500:],
    )
    conclusion = _run_conclusion(run)
    logger.info("[alarm_id=%s] 解析结果: %s", alarm_id, json.dumps(conclusion, ensure_ascii=False))
    return conclusion, run_id


def judge_alarm_with_reuse(alarm_data: dict, leader_conclusion: dict, alarm_id=None):
    """复用组长结论研判：复用 alert_conclusion 和 behavioral_result，只重新输出分析部分。"""
    alarm_json = json.dumps(alarm_data, ensure_ascii=False)
    ac = leader_conclusion.get("alert_conclusion")
    br = leader_conclusion.get("behavioral_result")
    reuse_note = (
        f"该告警与相似组内已研判告警相似。请直接复用以下结论（不要改变）："
        f"alert_conclusion={ac}，behavioral_result={br}。"
        f"仅重新输出 detailed_analysis、analysis、advice 三个字段。"
    )
    result = _call_agentcompose(
        "agentcompose.v2.RunService/RunAgent",
        {
            "projectId": JUDGE_PROJECT_ID,
            "agentName": JUDGE_AGENT_NAME,
            "prompt": "请研判以下安全告警，输出结构化 JSON 结论：" + alarm_json + "\n\n" + reuse_note,
        },
        timeout=600,
    )
    run = result.get("run", {})
    run_id = (run.get("summary") or {}).get("runId")
    output = run.get("output", "")
    logger.info(
        "[alarm_id=%s] 复用研判 agent 原始 output (%d 字符):\n  [后500] %s",
        alarm_id, len(output), output[-500:],
    )
    conclusion = _run_conclusion(run)
    # 强制复用组长结论（双保险，防止模型不遵守）
    conclusion["alert_conclusion"] = ac
    conclusion["behavioral_result"] = br
    return conclusion, run_id


def batch_judge_staged(task_id: int, alarm_ids: list[int]):
    """分阶段研判：先组长（正常研判），后组员（复用组长结论）。"""
    from concurrent.futures import ThreadPoolExecutor

    leaders = []
    members = []
    for aid in alarm_ids:
        gid = database.get_alarm_similar_group(aid)
        if gid is None or gid == aid:
            leaders.append(aid)
        else:
            members.append(aid)

    def judge_normal(alarm_id: int):
        try:
            alarm = database.get_alarm(alarm_id)
            if alarm is None:
                return
            alarm_data = database.parse_standard_fields(alarm)
            judgement_id = database.create_judgement(
                alarm_id, "running", datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            )
            try:
                conclusion, run_id = judge_alarm(alarm_data, alarm_id)
                database.update_judgement(judgement_id, "success", conclusion=conclusion, run_id=run_id)
            except Exception as exc:
                logger.error("组长研判失败 alarm_id=%s: %s", alarm_id, exc)
                database.update_judgement(judgement_id, "failed", error=str(exc))
        finally:
            database.increment_judge_done(task_id)

    def judge_reuse(alarm_id: int):
        try:
            alarm = database.get_alarm(alarm_id)
            if alarm is None:
                return
            alarm_data = database.parse_standard_fields(alarm)
            gid = database.get_alarm_similar_group(alarm_id)
            leader_conclusion = database.get_group_first_conclusion(gid) if gid else None
            judgement_id = database.create_judgement(
                alarm_id, "running", datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            )
            try:
                if leader_conclusion:
                    conclusion, run_id = judge_alarm_with_reuse(alarm_data, leader_conclusion, alarm_id)
                else:
                    conclusion, run_id = judge_alarm(alarm_data, alarm_id)
                database.update_judgement(judgement_id, "success", conclusion=conclusion, run_id=run_id)
            except Exception as exc:
                logger.error("组员研判失败 alarm_id=%s: %s", alarm_id, exc)
                database.update_judgement(judgement_id, "failed", error=str(exc))
        finally:
            database.increment_judge_done(task_id)

    # 阶段1：研判组长
    with ThreadPoolExecutor(max_workers=1) as pool:
        list(pool.map(judge_normal, leaders))
    # 阶段2：研判组员（复用组长结论）
    with ThreadPoolExecutor(max_workers=1) as pool:
        list(pool.map(judge_reuse, members))

    # 相似组内告警全部研判完成后，触发事件生成
    from events import generate_events
    try:
        generate_events(task_id)
    except Exception as exc:
        logger.error("事件生成失败 task_id=%s: %s", task_id, exc)


@router.post("/alarms/{alarm_id}/judge")
def judge_alarm_endpoint(request: Request, alarm_id: int, user: str = Depends(get_current_user)):
    alarm = database.get_alarm(alarm_id)
    if alarm is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="告警不存在")
    alarm_data = database.parse_standard_fields(alarm)

    judgement_id = database.create_judgement(
        alarm_id, "running", datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    )
    try:
        conclusion, run_id = judge_alarm(alarm_data, alarm_id)
        database.update_judgement(judgement_id, "success", conclusion=conclusion, run_id=run_id)
        return JSONResponse(content={"ok": True, "conclusion": conclusion})
    except Exception as exc:
        database.update_judgement(judgement_id, "failed", error=str(exc))
        logger.error("研判失败 alarm_id=%s: %s", alarm_id, exc)
        return JSONResponse(status_code=500, content={"ok": False, "error": "研判失败"})


def _iter_connect_messages(byte_iter):
    """解析 Connect RPC 流式响应的 envelope framing（1 byte flags + 4 byte 长度 + payload）。"""
    buf = b""
    for chunk in byte_iter:
        buf += chunk
        while len(buf) >= 5:
            flags = buf[0]
            length = int.from_bytes(buf[1:5], "big")
            if len(buf) < 5 + length:
                break
            payload = buf[5:5 + length]
            buf = buf[5 + length:]
            if flags == 0 and payload:
                yield payload


@router.post("/alarms/{alarm_id}/judge/stream")
def judge_stream_endpoint(request: Request, alarm_id: int, user: str = Depends(get_current_user)):
    alarm = database.get_alarm(alarm_id)
    if alarm is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="告警不存在")
    alarm_data = database.parse_standard_fields(alarm)
    alarm_json = json.dumps(alarm_data, ensure_ascii=False)

    def _store_result(run_id: str, judgement_id: int):
        """后台线程：轮询 run 直到完成，存结果（前端断开也照常执行）。"""
        for _ in range(120):
            time.sleep(5)
            try:
                detail = _call_agentcompose(
                    "agentcompose.v2.RunService/GetRun",
                    {"runId": run_id, "projectId": JUDGE_PROJECT_ID},
                    timeout=60,
                )
                run = detail.get("run", {})
                run_status = run.get("summary", {}).get("status", "")
                if run_status in ("RUN_STATUS_SUCCEEDED", "RUN_STATUS_FAILED", "RUN_STATUS_CANCELED"):
                    conclusion = _run_conclusion(run)
                    database.update_judgement(judgement_id, "success", conclusion=conclusion, run_id=run_id)
                    return
            except Exception:
                pass
        database.update_judgement(judgement_id, "failed", error="研判超时", run_id=run_id)

    def generate():
        judgement_id = database.create_judgement(
            alarm_id, "running", datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        )
        run_id = None
        try:
            # 1. StartAgentRun 异步启动（提交后断开不会取消 run）
            start_result = _call_agentcompose(
                "agentcompose.v2.RunService/StartAgentRun",
                {
                    "run": {
                        "projectId": JUDGE_PROJECT_ID,
                        "agentName": JUDGE_AGENT_NAME,
                        "prompt": "请研判以下安全告警，输出结构化 JSON 结论：" + alarm_json,
                    }
                },
                timeout=60,
            )
            run_id = start_result.get("run", {}).get("runId")
            if not run_id:
                raise RuntimeError("StartAgentRun 未返回 runId")

            # 2. 后台线程轮询存结果
            threading.Thread(target=_store_result, args=(run_id, judgement_id), daemon=True).start()

            # 3. FollowRunLogs 流式跟随日志
            full_output = ""
            follow_body = {"projectId": JUDGE_PROJECT_ID, "runId": run_id, "follow": True}
            req_payload = json.dumps(follow_body).encode("utf-8")
            envelope = b"\x00" + len(req_payload).to_bytes(4, "big") + req_payload
            with httpx.stream(
                "POST", f"{AGENT_COMPOSE_URL}/agentcompose.v2.RunService/FollowRunLogs",
                content=envelope,
                headers={"Content-Type": "application/connect+json"},
                timeout=600.0,
            ) as resp:
                for payload in _iter_connect_messages(resp.iter_bytes()):
                    try:
                        msg = json.loads(payload)
                    except (json.JSONDecodeError, TypeError):
                        continue
                    chunk = msg.get("data", "")
                    if chunk:
                        full_output += chunk
                        yield f"data: {json.dumps({'type': 'chunk', 'chunk': chunk}, ensure_ascii=False)}\n\n"
                    if msg.get("isFinal"):
                        break

            # 4. GetRun 拿最终结果
            detail = _call_agentcompose(
                "agentcompose.v2.RunService/GetRun",
                {"runId": run_id, "projectId": JUDGE_PROJECT_ID},
                timeout=60,
            )
            run = detail.get("run", {})
            conclusion = _run_conclusion(run) if run else _parse_agent_json(full_output)
            database.update_judgement(judgement_id, "success", conclusion=conclusion, run_id=run_id)
            yield f"data: {json.dumps({'type': 'done', 'conclusion': conclusion, 'run_id': run_id}, ensure_ascii=False)}\n\n"
        except GeneratorExit:
            # 前端断开：run 在 agent-compose 后台继续，_store_result 线程会存结果
            raise
        except Exception as exc:
            database.update_judgement(judgement_id, "failed", error=str(exc), run_id=run_id)
            logger.error("流式研判失败 alarm_id=%s: %s", alarm_id, exc)
            yield f"data: {json.dumps({'type': 'error', 'error': '研判失败'}, ensure_ascii=False)}\n\n"

    return StreamingResponse(generate(), media_type="text/event-stream")


@router.get("/alarms/{alarm_id}/judgements")
def list_judgements_endpoint(request: Request, alarm_id: int, user: str = Depends(get_current_user)):
    """获取某告警的全部历史研判记录。"""
    alarm = database.get_alarm(alarm_id)
    if alarm is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="告警不存在")
    judgements = database.list_judgements(alarm_id)
    return JSONResponse(content={"ok": True, "judgements": judgements})
