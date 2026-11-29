import json
from typing import Optional

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse

import database
from auth import get_current_user
from core import templates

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
        return JSONResponse(status_code=500, content={"ok": False, "error": str(exc)})


@router.post("/aggregation/strategies/batch-update")
def batch_update_strategies(
    request: Request,
    strategies: str = Form(...),
    user: str = Depends(get_current_user),
):
    """批量保存聚合策略：strategies 为 JSON 数组 [{id, enabled, threshold}]。"""
    try:
        items = json.loads(strategies)
        for item in items:
            database.update_aggregation_strategy(
                item["id"],
                threshold=item.get("threshold"),
                enabled=item.get("enabled"),
            )
        return JSONResponse(content={"ok": True})
    except Exception as exc:
        return JSONResponse(status_code=500, content={"ok": False, "error": str(exc)})
