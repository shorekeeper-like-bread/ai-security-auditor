"""Xem, tải, áp dụng và hoàn tác bản vá."""
import json

from fastapi import APIRouter
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel

from .. import db
from ..fix.edits import side_by_side
from ..models import ApiError, found
from ..worker.manager import manager

router = APIRouter(prefix="/api/patches")


class Apply(BaseModel):
    run_tests: bool = False


class Rollback(BaseModel):
    force: bool = False


def patch_json(conn, row) -> dict:
    d = dict(row)
    d.pop("edits")
    d["gate"], d["recheck"] = json.loads(row["gate"]), json.loads(row["recheck"] or "null")
    d["files"] = side_by_side(row["diff"])
    d["backups"] = [r[0] for r in conn.execute(
        "SELECT backup_path FROM patch_files WHERE patch_id=? AND backup_path IS NOT NULL", (row["id"],))]
    d["tests"] = [dict(r) for r in conn.execute(
        "SELECT phase, command, exit_code, passed, failed, failed_ids, duration_ms, output_tail, created_at "
        "FROM test_runs WHERE patch_id=? ORDER BY id DESC LIMIT 2", (row["id"],))]
    return d


def _patch(conn, pid: str):
    return found(conn.execute(
        "SELECT p.*, f.scan_id, s.project_id FROM patches p JOIN findings f ON f.id=p.finding_id "
        "JOIN scans s ON s.id=f.scan_id WHERE p.id=?", (pid,)).fetchone(), "bản vá")


@router.get("/{pid}.diff", response_class=PlainTextResponse)
def diff(pid: str):
    with db.open_db() as conn:
        return PlainTextResponse(_patch(conn, pid)["diff"])


@router.get("/{pid}")
def get(pid: str):
    with db.open_db() as conn:
        return patch_json(conn, _patch(conn, pid))


@router.post("/{pid}/apply", status_code=202)
def apply(pid: str, body: Apply):
    with db.open_db() as conn:
        p = _patch(conn, pid)
        if p["status"] not in ("verified", "rolled_back"):
            raise ApiError(409, "NOT_APPLICABLE", "Bản vá này chưa đạt đủ bước kiểm nên không áp dụng tự động.",
                           "Bạn vẫn có thể sao chép và sửa tay.")
        if body.run_tests:
            pr = conn.execute("SELECT source_type FROM projects WHERE id=?", (p["project_id"],)).fetchone()
            if pr["source_type"] in ("zip", "git"):
                raise ApiError(409, "TESTS_BLOCKED", "Không chạy test của mã lấy từ ZIP hoặc Git.",
                               "Test là mã chạy thật trên máy bạn, chỉ bật với dự án bạn tin tưởng.")
    manager.submit("apply_patch", p["scan_id"], patch_id=pid, finding_id=p["finding_id"], run_tests=body.run_tests)
    return {"ok": True}


@router.post("/{pid}/rollback", status_code=202)
def rollback(pid: str, body: Rollback):
    with db.open_db() as conn:
        p = _patch(conn, pid)
        if p["status"] != "applied":
            raise ApiError(409, "NOT_APPLIED", "Bản vá này đang không được áp dụng.")
    manager.submit("rollback", p["scan_id"], patch_id=pid, finding_id=p["finding_id"], force=body.force)
    return {"ok": True}
