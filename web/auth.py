import time

from fastapi import APIRouter, Form, HTTPException, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse

import database
from core import templates

router = APIRouter()

# 登录失败限制：同一 IP 失败 5 次锁 1 分钟
MAX_ATTEMPTS = 5
LOCK_SECONDS = 60
_login_failures: dict[str, tuple[int, float]] = {}


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _is_locked(ip: str) -> bool:
    entry = _login_failures.get(ip)
    if entry is None:
        return False
    if time.time() >= entry[1]:
        _login_failures.pop(ip, None)
        return False
    return entry[0] >= MAX_ATTEMPTS


def _record_failure(ip: str) -> int:
    entry = _login_failures.get(ip)
    count = (entry[0] + 1) if entry and time.time() < entry[1] else 1
    _login_failures[ip] = (count, time.time() + LOCK_SECONDS)
    return count


def _clear_failure(ip: str) -> None:
    _login_failures.pop(ip, None)


def get_current_user(request: Request) -> str:
    username = request.session.get("username")
    if username is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="未登录")
    return username


@router.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    error = request.session.pop("login_error", None)
    return templates.TemplateResponse("login.html", {"request": request, "error": error})


@router.post("/login")
def login(request: Request, username: str = Form(...), password: str = Form(...)):
    ip = _client_ip(request)
    if _is_locked(ip):
        request.session["login_error"] = "尝试次数过多，请 1 分钟后再试"
        return RedirectResponse(url="/login", status_code=status.HTTP_302_FOUND)
    if not database.verify_user(username, password):
        count = _record_failure(ip)
        left = MAX_ATTEMPTS - count
        if left <= 0:
            request.session["login_error"] = "尝试次数过多，请 1 分钟后再试"
        else:
            request.session["login_error"] = f"用户名或密码错误，还可尝试 {left} 次"
        return RedirectResponse(url="/login", status_code=status.HTTP_302_FOUND)
    _clear_failure(ip)
    request.session["username"] = username
    return RedirectResponse(url="/tasks", status_code=status.HTTP_302_FOUND)


@router.post("/logout")
def logout(request: Request):
    request.session.clear()
    return RedirectResponse(url="/login", status_code=status.HTTP_302_FOUND)
