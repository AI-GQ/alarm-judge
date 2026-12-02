import json
import os
import urllib.error
import urllib.request

from log import get_logger

logger = get_logger("agentcompose")

AGENT_COMPOSE_URL = os.environ.get("AGENT_COMPOSE_URL", "http://agent-compose:7410")


def _call_agentcompose(service_method: str, body: dict, timeout: int = 30) -> dict:
    """调用 agent-compose 的 Connect RPC API。"""
    url = f"{AGENT_COMPOSE_URL}/{service_method}"
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        try:
            detail = exc.read().decode("utf-8", errors="replace")
        except Exception:
            detail = ""
        logger.error("agent-compose 返回 HTTP %s：%s", exc.code, detail[:4000])
        raise RuntimeError(f"agent-compose 返回 HTTP {exc.code}") from exc


def fetch_projects_and_agents() -> list[dict]:
    """获取 agent-compose 上的所有 project 及其 agent 列表。"""
    listed = _call_agentcompose("agentcompose.v2.ProjectService/ListProjects", {})
    projects = []
    for p in listed.get("projects", []):
        pid = p.get("projectId")
        agents = []
        try:
            detail = _call_agentcompose(
                "agentcompose.v2.ProjectService/GetProject",
                {"project": {"projectId": pid}, "includeSpec": False},
            )
            agents = detail.get("project", {}).get("agents", [])
        except Exception:
            agents = []
        projects.append({
            "project_id": pid,
            "name": p.get("name"),
            "agent_count": p.get("agentCount", 0),
            "scheduler_count": p.get("schedulerCount", 0),
            "running_run_count": p.get("runningRunCount", 0),
            "agents": agents,
        })
    return projects
