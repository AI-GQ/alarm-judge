from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, JSONResponse

from agentcompose import _call_agentcompose, fetch_projects_and_agents
from auth import get_current_user
from core import templates
from log import get_logger

logger = get_logger("agents")

router = APIRouter()


@router.get("/agents", response_class=HTMLResponse)
def agents_page(request: Request, user: str = Depends(get_current_user)):
    projects = []
    error = None
    try:
        projects = fetch_projects_and_agents()
    except Exception as exc:
        logger.error("无法连接 agent-compose: %s", exc)
        error = "智能体连接失败"
    return templates.TemplateResponse(
        "agents.html",
        {"request": request, "username": user, "projects": projects, "error": error},
    )


@router.get("/agents/runs")
def agent_runs_endpoint(
    request: Request,
    project_id: str,
    agent_name: str,
    user: str = Depends(get_current_user),
):
    """获取某个 agent 的历史 run（会话）列表。"""
    try:
        result = _call_agentcompose(
            "agentcompose.v2.RunService/ListRuns",
            {"projectId": project_id, "agentName": agent_name, "limit": 100},
        )
        return JSONResponse(content={"ok": True, "runs": result.get("runs", [])})
    except Exception as exc:
        logger.error("agent-compose 调用失败: %s", exc)
        return JSONResponse(status_code=500, content={"ok": False, "error": "智能体调用失败"})


@router.get("/agents/run")
def agent_run_detail_endpoint(
    request: Request,
    run_id: str,
    project_id: str,
    user: str = Depends(get_current_user),
):
    """获取单个 run 的完整详情（prompt + output）。"""
    try:
        result = _call_agentcompose(
            "agentcompose.v2.RunService/GetRun",
            {"runId": run_id, "projectId": project_id},
        )
        return JSONResponse(content={"ok": True, "run": result.get("run", {})})
    except Exception as exc:
        logger.error("agent-compose 调用失败: %s", exc)
        return JSONResponse(status_code=500, content={"ok": False, "error": "智能体调用失败"})


@router.get("/agents/scheduler-runs")
def scheduler_runs_endpoint(
    request: Request,
    project_id: str,
    agent_name: str,
    user: str = Depends(get_current_user),
):
    """获取某个 agent 的 scheduler run（任务）列表。"""
    try:
        result = _call_agentcompose(
            "agentcompose.v2.ProjectService/ListSchedulerRuns",
            {"project": {"projectId": project_id}, "agentName": agent_name, "limit": 100},
        )
        return JSONResponse(content={"ok": True, "runs": result.get("runs", [])})
    except Exception as exc:
        logger.error("agent-compose 调用失败: %s", exc)
        return JSONResponse(status_code=500, content={"ok": False, "error": "智能体调用失败"})


@router.get("/agents/scheduler-run")
def scheduler_run_detail_endpoint(
    request: Request,
    run_id: str,
    project_id: str,
    user: str = Depends(get_current_user),
):
    """获取单个 scheduler run 的详情（result_json + payload_json）。"""
    try:
        result = _call_agentcompose(
            "agentcompose.v2.ProjectService/GetSchedulerRun",
            {"project": {"projectId": project_id}, "runId": run_id},
        )
        return JSONResponse(content={"ok": True, "run": result.get("run", {})})
    except Exception as exc:
        logger.error("agent-compose 调用失败: %s", exc)
        return JSONResponse(status_code=500, content={"ok": False, "error": "智能体调用失败"})


@router.get("/agents/schedulers")
def schedulers_endpoint(
    request: Request,
    project_id: str,
    user: str = Depends(get_current_user),
):
    """获取项目的 scheduler 列表（含 trigger 摘要）。"""
    try:
        result = _call_agentcompose(
            "agentcompose.v2.ProjectService/ListSchedulers", {}
        )
        schedulers = [
            s for s in result.get("schedulers", []) if s.get("projectId") == project_id
        ]
        return JSONResponse(content={"ok": True, "schedulers": schedulers})
    except Exception as exc:
        logger.error("agent-compose 调用失败: %s", exc)
        return JSONResponse(status_code=500, content={"ok": False, "error": "智能体调用失败"})


@router.get("/agents/scheduler")
def scheduler_detail_endpoint(
    request: Request,
    scheduler_id: str,
    user: str = Depends(get_current_user),
):
    """获取单个 scheduler 的 trigger 详情。"""
    try:
        result = _call_agentcompose(
            "agentcompose.v2.ProjectService/GetScheduler",
            {"schedulerId": scheduler_id},
        )
        return JSONResponse(content={"ok": True, "scheduler": result})
    except Exception as exc:
        logger.error("agent-compose 调用失败: %s", exc)
        return JSONResponse(status_code=500, content={"ok": False, "error": "智能体调用失败"})
