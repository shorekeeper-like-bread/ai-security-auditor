"""Dự án: thêm từ thư mục, ZIP, link Git hoặc dự án mẫu."""
import io
import os
import shutil
import zipfile
from typing import Literal

from fastapi import APIRouter, UploadFile
from fastapi.responses import Response
from pydantic import BaseModel

from .. import db, paths
from ..config import ZIP_MAX_PACKED
from ..intake import git_clone, walker, zip_safe
from ..models import ApiError, found
from ..worker.manager import manager
from .fs import check_folder

router = APIRouter(prefix="/api/projects")


class NewProject(BaseModel):
    source: Literal["folder", "git", "sample"]
    path: str = ""
    url: str = ""


class ProjectPatch(BaseModel):
    offline_only: bool | None = None
    allow_tests: bool | None = None


def project_json(row) -> dict:
    d = dict(row)
    for k in ("is_workspace", "offline_only", "allow_tests"):
        d[k] = bool(d[k])
    return d


def _add(conn, name, source, ref, root, workspace) -> dict:
    row = conn.execute("SELECT * FROM projects WHERE root_path=?", (str(root),)).fetchone()
    if row is None:
        conn.execute("INSERT INTO projects(id,name,source_type,source_ref,root_path,is_workspace,created_at) "
                     "VALUES(?,?,?,?,?,?,?)", (db.new_id("p_"), name, source, ref, str(root), workspace, db.now()))
        row = conn.execute("SELECT * FROM projects WHERE root_path=?", (str(root),)).fetchone()
    return project_json(row)


@router.get("")
def list_projects():
    with db.open_db() as conn:
        out = []
        for p in conn.execute("SELECT * FROM projects ORDER BY created_at DESC"):
            last = conn.execute("SELECT id,mode,status,score,grade,created_at FROM scans WHERE project_id=? "
                                "ORDER BY created_at DESC LIMIT 1", (p["id"],)).fetchone()
            out.append({**project_json(p), "last_scan": dict(last) if last else None})
        return out


@router.post("")
def create(body: NewProject):
    with db.open_db() as conn:
        if body.source == "folder":
            folder = check_folder(body.path)
            return _add(conn, os.path.basename(folder) or folder, "folder", folder, folder, 0)
        root = paths.sub("ws") / db.new_id()
        if body.source == "sample":
            shutil.copytree(paths.SAMPLE, root, ignore=shutil.ignore_patterns("__pycache__", ".pytest_cache", "*.db"))
            return _add(conn, "Dự án mẫu", "sample", "sample_vulnerable_app", root, 1)
        try:
            url = git_clone.check_url(body.url)
        except git_clone.CloneError as e:
            raise ApiError(400, "BAD_URL", str(e)) from e
        if not shutil.which("git"):
            raise ApiError(503, "NO_GIT", "Máy chưa có Git.", "Cài từ https://git-scm.com/download/win")
        name = url.rstrip("/").rsplit("/", 1)[-1].removesuffix(".git") or "repo"
        return _add(conn, name, "git", url, root, 1)


@router.post("/upload")
def upload(file: UploadFile):
    name = os.path.basename((file.filename or "du-an.zip").replace("\\", "/"))
    root = paths.sub("ws") / db.new_id()
    packed = root.with_suffix(".zip")
    try:
        size = 0
        with open(packed, "wb") as out:
            while chunk := file.file.read(1 << 20):
                size += len(chunk)
                if size > ZIP_MAX_PACKED:
                    raise zip_safe.BadZip("ZIP lớn hơn 300 MB.")
                out.write(chunk)
        items = zip_safe.plan(packed)
    except zip_safe.BadZip as e:
        packed.unlink(missing_ok=True)
        raise ApiError(400, "BAD_ZIP", str(e), "Không có gì được ghi ra ngoài.") from e
    langs: dict[str, int] = {}
    for _, rel in items:
        lang = walker.LANGS.get(os.path.splitext(rel)[1].lower())
        if lang and not set(rel.split("/")[:-1]) & walker.SKIP_DIRS:
            langs[walker.LANG_NAMES[lang]] = langs.get(walker.LANG_NAMES[lang], 0) + 1
    with db.open_db() as conn:
        project = _add(conn, name.removesuffix(".zip") or "du-an", "zip", name, root, 1)
    return {**project, "files_by_lang": langs}


@router.patch("/{pid}")
def update(pid: str, body: ProjectPatch):
    with db.open_db() as conn:
        for key, value in body.model_dump(exclude_none=True).items():
            conn.execute(f"UPDATE projects SET {key}=? WHERE id=?", (int(value), pid))
        return project_json(found(conn.execute("SELECT * FROM projects WHERE id=?", (pid,)).fetchone(), "dự án"))


@router.delete("/{pid}")
def delete(pid: str):
    with db.open_db() as conn:
        p = found(conn.execute("SELECT * FROM projects WHERE id=?", (pid,)).fetchone(), "dự án")
        scans = [r[0] for r in conn.execute("SELECT id FROM scans WHERE project_id=?", (pid,))]
        for s in scans:
            manager.cancel(s)
        patches = [r[0] for r in conn.execute(
            "SELECT p.id FROM patches p JOIN findings f ON f.id=p.finding_id JOIN scans s ON s.id=f.scan_id "
            "WHERE s.project_id=?", (pid,))]
        conn.execute("DELETE FROM projects WHERE id=?", (pid,))
    if p["is_workspace"]:  # chỉ xóa bản sao do ứng dụng tạo, không bao giờ xóa thư mục của người dùng
        shutil.rmtree(paths.io_path(p["root_path"]), ignore_errors=True)
        paths.Path(p["root_path"] + ".zip").unlink(missing_ok=True)
    for patch in patches:
        shutil.rmtree(paths.sub("backups") / patch, ignore_errors=True)
    return {"ok": True}


@router.get("/{pid}/export.zip")
def export(pid: str):
    with db.open_db() as conn:
        p = found(conn.execute("SELECT * FROM projects WHERE id=?", (pid,)).fetchone(), "dự án")
    if not p["is_workspace"]:
        raise ApiError(409, "IN_PLACE", "Dự án này được vá ngay tại thư mục gốc nên không cần tải về.")
    top, buf = paths.io_path(p["root_path"]), io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for d, dirs, files in os.walk(top):
            dirs[:] = [x for x in dirs if x not in (".git", "node_modules", "__pycache__")]
            for f in files:
                full = os.path.join(d, f)
                z.write(full, os.path.relpath(full, top))
    return Response(buf.getvalue(), media_type="application/zip")
