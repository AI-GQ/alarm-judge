import json
from typing import Optional

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse

import database
from auth import get_current_user
from core import templates
from log import get_logger

logger = get_logger("aggregation")

router = APIRouter()


@router.get("/aggregation", response_class=HTMLResponse)
def aggregation_page(request: Request, user: str = Depends(get_current_user)):
    return templates.TemplateResponse(
        "aggregation.html",
        {"request": request, "username": user},
    )


@router.get("/aggregation/strategies")
def list_strategies(request: Request, user: str = Depends(get_current_user)):
    strategies = database.list_aggregation_strategies()
    return JSONResponse(content={"ok": True, "strategies": strategies})


@router.post("/aggregation/strategies/{strategy_id}/update")
def update_strategy(
    request: Request,
    strategy_id: int,
    threshold: Optional[float] = Form(None),
    enabled: Optional[int] = Form(None),
    user: str = Depends(get_current_user),
):
    try:
        database.update_aggregation_strategy(strategy_id, threshold=threshold, enabled=enabled)
        return JSONResponse(content={"ok": True})
    except Exception as exc:
        logger.error("聚合策略更新失败 id=%s: %s", strategy_id, exc)
        return JSONResponse(status_code=500, content={"ok": False, "error": "聚合策略更新失败"})


@router.post("/aggregation/strategies/batch-update")
def batch_update_strategies(
    request: Request,
    strategies: str = Form(...),
    user: str = Depends(get_current_user),
):
    """批量保存聚合策略：strategies 为 JSON 数组 [{id, enabled, threshold}]。"""
    try:
        items = json.loads(strategies)
    except (json.JSONDecodeError, TypeError):
        return JSONResponse(status_code=400, content={"ok": False, "error": "strategies 必须是合法 JSON"})
    if not isinstance(items, list):
        return JSONResponse(status_code=400, content={"ok": False, "error": "strategies 必须是数组"})
    for item in items:
        if not isinstance(item, dict):
            return JSONResponse(status_code=400, content={"ok": False, "error": "策略条目格式错误"})
        sid = item.get("id")
        enabled = item.get("enabled")
        threshold = item.get("threshold")
        if not isinstance(sid, int):
            return JSONResponse(status_code=400, content={"ok": False, "error": "策略 id 必须是整数"})
        if enabled is not None and enabled not in (0, 1):
            return JSONResponse(status_code=400, content={"ok": False, "error": "enabled 只能是 0 或 1"})
        if threshold is not None:
            if isinstance(threshold, bool) or not isinstance(threshold, (int, float)):
                return JSONResponse(status_code=400, content={"ok": False, "error": "threshold 必须是数字"})
            if not (0 <= threshold <= 1):
                return JSONResponse(status_code=400, content={"ok": False, "error": "threshold 必须在 0-1 之间"})
            if abs(threshold * 10 - round(threshold * 10)) > 1e-6:
                return JSONResponse(status_code=400, content={"ok": False, "error": "threshold 必须是 0.1 的倍数"})
    for item in items:
        database.update_aggregation_strategy(
            item["id"], threshold=item.get("threshold"), enabled=item.get("enabled")
        )
    return JSONResponse(content={"ok": True})
