"""Ứng dụng FastAPI: ghép API, giao diện tĩnh và vòng đời của worker."""
import asyncio
import re
import shutil
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from . import db, paths
from .api import findings, fs, patches, projects, scans, settings, ws
from .config import APP_ID, VERSION
from .models import ApiError
from .security import TOKEN, Guard
from .worker.hub import hub
from .worker.manager import manager

WEB = Path(__file__).with_name("web")


@asynccontextmanager
async def lifespan(app: FastAPI):
    db.init()
    shutil.rmtree(paths.sub("shadow"), ignore_errors=True)
    hub.loop = asyncio.get_running_loop()
    manager.start()
    yield
    manager.shutdown()


app = FastAPI(title="AI Security Auditor", version=VERSION, lifespan=lifespan, docs_url=None, redoc_url=None,
              openapi_url=None)
for module in (projects, scans, findings, patches, settings, fs, ws):
    app.include_router(module.router)


@app.exception_handler(ApiError)
async def on_api_error(_: Request, e: ApiError):
    return JSONResponse({"error": {"code": e.code, "message": e.message, "hint": e.hint}}, e.status)


@app.exception_handler(RequestValidationError)
async def on_bad_input(_: Request, e: RequestValidationError):
    fields = ", ".join(str(x["loc"][-1]) for x in e.errors())
    return JSONResponse({"error": {"code": "BAD_INPUT", "message": f"Dữ liệu gửi lên chưa đúng: {fields}.",
                                   "hint": ""}}, 422)


@app.exception_handler(Exception)
async def on_crash(_: Request, e: Exception):
    return JSONResponse({"error": {"code": "INTERNAL", "message": f"Máy chủ gặp lỗi: {type(e).__name__}.",
                                   "hint": "Chi tiết nằm trong cửa sổ run.bat."}}, 500)


@app.get("/api/health")
def health():
    return {"app": APP_ID, "version": VERSION, "home": str(paths.home())}


@app.get("/api/system")
def system_info():
    from .system import collect
    return collect()


@app.get("/", response_class=HTMLResponse)
def index():
    html = (WEB / "index.html").read_text(encoding="utf-8")
    return re.sub(r"%(TOKEN|VERSION)%", lambda m: {"TOKEN": TOKEN, "VERSION": VERSION}[m.group(1)], html)


app.mount("/static", StaticFiles(directory=WEB), name="static")
app.add_middleware(Guard)
