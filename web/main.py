import os

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from starlette.middleware.sessions import SessionMiddleware

import database
from log import setup_logging
from aggregation import router as aggregation_router
from agents import router as agents_router
from alarms import router as alarms_router
from auth import router as auth_router
from judge import router as judge_router
from octobus import router as octobus_router
from ingest import router as ingest_router

app = FastAPI(title="Alarm Judge")
SECRET_KEY = os.environ.get("SECRET_KEY")
if not SECRET_KEY:
    raise RuntimeError("未配置环境变量 SECRET_KEY，请设置强随机密钥后再启动")
app.add_middleware(SessionMiddleware, secret_key=SECRET_KEY, https_only=True)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Strict-Transport-Security"] = "max-age=31536000"
    return response


@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException):
    if exc.status_code == status.HTTP_401_UNAUTHORIZED:
        return RedirectResponse(url="/login", status_code=status.HTTP_302_FOUND)
    return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail})


@app.on_event("startup")
def startup() -> None:
    setup_logging()
    database.init_db()


@app.get("/", response_class=HTMLResponse)
def index(request: Request):
    return RedirectResponse(url="/tasks", status_code=status.HTTP_302_FOUND)


app.include_router(auth_router)
app.include_router(alarms_router)
app.include_router(agents_router)
app.include_router(judge_router)
app.include_router(octobus_router)
app.include_router(aggregation_router)
app.include_router(ingest_router)
