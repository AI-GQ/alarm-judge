import json
import os
import urllib.parse
import urllib.request
from typing import Optional

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, JSONResponse

from auth import get_current_user
from core import templates
from log import get_logger

logger = get_logger("octobus")

router = APIRouter()

OCTOBUS_URL = os.environ.get("OCTOBUS_URL", "http://octobus:9000")
OCTOBUS_ADMIN_TOKEN = os.environ.get("OCTOBUS_ADMIN_TOKEN", "")


def fetch_octobus_logs(
    capset: Optional[str] = None,
    instance: Optional[str] = None,
    service: Optional[str] = None,
    limit: int = 200,
) -> list[dict]:
    """调 OctoBus admin API 获取 access.log 调用记录（NDJSON，每行一个 JSON）。"""
    params = []
    if capset:
        params.append(f"capset={urllib.parse.quote(capset)}")
    if instance:
        params.append(f"instance={urllib.parse.quote(instance)}")
    if service:
        params.append(f"service={urllib.parse.quote(service)}")
    if limit:
        params.append(f"limit={limit}")
    url = f"{OCTOBUS_URL}/admin/v1/logs/access"
    if params:
        url += "?" + "&".join(params)
    req = urllib.request.Request(
        url,
        headers={"Authorization": f"Bearer {OCTOBUS_ADMIN_TOKEN}"},
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        content = resp.read().decode("utf-8")
    records = []
    for line in content.strip().split("\n"):
        line = line.strip()
        if line:
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if rec.get("protocol") == "grpc_reflection":
                continue
            records.append(rec)
    records.reverse()
    return records


@router.get("/octobus", response_class=HTMLResponse)
def octobus_logs_page(request: Request, user: str = Depends(get_current_user)):
    return templates.TemplateResponse(
        "octobus.html",
        {"request": request, "username": user},
    )


@router.get("/octobus/logs")
def octobus_logs_api(
    request: Request,
    capset: Optional[str] = None,
    instance: Optional[str] = None,
    service: Optional[str] = None,
    user: str = Depends(get_current_user),
):
    try:
        records = fetch_octobus_logs(capset=capset, instance=instance, service=service)
        return JSONResponse(content={"ok": True, "records": records})
    except Exception as exc:
        logger.error("octobus 调用失败: %s", exc)
        return JSONResponse(status_code=500, content={"ok": False, "error": "octobus 调用失败"})


def _octobus_get(path: str) -> dict:
    """调 OctoBus admin API 的 GET 接口。"""
    url = f"{OCTOBUS_URL}{path}"
    req = urllib.request.Request(
        url,
        headers={"Authorization": f"Bearer {OCTOBUS_ADMIN_TOKEN}"},
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


@router.get("/octobus/links")
def octobus_links_endpoint(request: Request, user: str = Depends(get_current_user)):
    """获取三层链路：service + instance + capset + 暴露方法。"""
    try:
        services = _octobus_get("/admin/v1/services")
        instances = _octobus_get("/admin/v1/instances")
        capsets = _octobus_get("/admin/v1/capsets")
        capset_list = capsets.get("capsets", [])
        for c in capset_list:
            cid = c.get("ID") or c.get("id")
            if cid:
                try:
                    m = _octobus_get(f"/admin/v1/capsets/{cid}/methods")
                    c["methods"] = m.get("methods", [])
                except Exception:
                    c["methods"] = []
        return JSONResponse(content={
            "ok": True,
            "services": services.get("services", []),
            "instances": instances.get("instances", []),
            "capsets": capset_list,
        })
    except Exception as exc:
        logger.error("octobus 调用失败: %s", exc)
        return JSONResponse(status_code=500, content={"ok": False, "error": "octobus 调用失败"})
