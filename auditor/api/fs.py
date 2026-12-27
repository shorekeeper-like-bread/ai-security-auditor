"""Chọn thư mục trên máy: hộp thoại Windows, hoặc duyệt trong ứng dụng."""
import os
import string
import subprocess
import sys
import threading

from fastapi import APIRouter

from .. import db, paths, procs
from ..intake import walker
from ..models import ApiError

router = APIRouter(prefix="/api/fs")
_picking = threading.Lock()
_DIALOG = """
import tkinter, tkinter.filedialog as fd, sys
r = tkinter.Tk(); r.withdraw(); r.attributes("-topmost", True); r.update()
p = fd.askdirectory(parent=r, title="Chọn thư mục mã nguồn cần kiểm toán", mustexist=True)
sys.stdout.buffer.write((p or "").encode("utf-8"))
"""


def check_folder(raw: str) -> str:
    path = os.path.abspath(raw.strip().strip('"').strip())
    if not raw.strip() or not os.path.isdir(paths.io_path(path)):
        raise ApiError(400, "NO_FOLDER", "Không tìm thấy thư mục này.", "Kiểm tra lại đường dẫn vừa dán.")
    norm = os.path.normcase(os.path.realpath(path))
    windows = os.path.normcase(os.environ.get("SystemRoot", "C:\\Windows"))
    if norm == os.path.normcase(os.path.splitdrive(norm)[0] + os.sep):
        raise ApiError(400, "TOO_WIDE", "Không quét cả ổ đĩa.", "Hãy chọn đúng thư mục của dự án.")
    for banned in (windows, os.path.normcase(os.path.realpath(paths.home()))):
        if norm == banned or norm.startswith(banned + os.sep):
            raise ApiError(400, "FORBIDDEN_FOLDER", "Thư mục này thuộc hệ thống, không phải mã nguồn của bạn.")
    return path


@router.post("/pick")
def pick():
    if not _picking.acquire(blocking=False):
        raise ApiError(409, "PICKER_OPEN", "Hộp thoại chọn thư mục đang mở.", "Tìm nó trên thanh tác vụ.")
    try:
        out = subprocess.run([sys.executable, "-X", "utf8", "-c", _DIALOG], capture_output=True, timeout=600,
                             creationflags=procs.NO_WINDOW)
    except subprocess.TimeoutExpired:
        return {"path": None}
    finally:
        _picking.release()
    if out.returncode:
        raise ApiError(503, "NO_DIALOG", "Không mở được hộp thoại chọn thư mục.", "Dùng phần duyệt thư mục bên dưới.")
    path = out.stdout.decode("utf-8")
    return {"path": os.path.normpath(path) if path else None}


@router.get("/list")
def list_dirs(path: str = ""):
    if not path:
        drives = [f"{d}:\\" for d in string.ascii_uppercase if os.path.isdir(f"{d}:\\")] if os.name == "nt" else ["/"]
        return {"path": "", "parent": None, "dirs": [{"name": d, "path": d} for d in drives],
                "home": os.path.expanduser("~")}
    full = os.path.abspath(path)
    try:
        dirs = sorted((e.name for e in os.scandir(paths.io_path(full)) if e.is_dir() and not e.name.startswith((".", "$"))),
                      key=str.lower)
    except OSError as e:
        raise ApiError(400, "NO_FOLDER", "Không mở được thư mục này.", "Chọn thư mục khác.") from e
    parent = os.path.dirname(full)
    return {"path": full, "parent": "" if parent == full else parent, "home": os.path.expanduser("~"),
            "dirs": [{"name": d, "path": os.path.join(full, d)} for d in dirs]}


@router.get("/inspect")
def inspect(path: str):
    folder = check_folder(path)
    seen = walker.inspect(folder)
    with db.open_db() as conn:
        speed = db.get_setting(conn, "scan_speed", 300_000)     # byte mỗi giây, đo ở lần quét lớn gần nhất trên máy này
    return {"path": folder, "name": os.path.basename(folder), "est_seconds": round(3 + seen["bytes"] / speed), **seen}
