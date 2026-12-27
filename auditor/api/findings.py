"""Chi tiết một phát hiện, quyết định của người dùng, nhờ AI xem lại, tạo bản vá."""
import json
from typing import Literal

from fastapi import APIRouter
from pydantic import BaseModel

from .. import db
from ..models import ApiError, found
from ..scan import catalog
from ..worker.manager import manager
from .patches import patch_json

router = APIRouter(prefix="/api/findings")


class Triage(BaseModel):
    decision: Literal["confirmed", "false_positive", "accepted_risk"] | None
    note: str = ""


class NewPatch(BaseModel):
    origin: Literal["template", "ai"]


def _finding(conn, fid: str):
    return found(conn.execute(
        "SELECT f.*, fi.path, s.project_id, s.mode, sy.qualname, r.method, r.path AS route, r.guards FROM findings f "
        "JOIN files fi ON fi.id=f.file_id JOIN scans s ON s.id=f.scan_id LEFT JOIN symbols sy ON sy.id=f.symbol_id "
        "LEFT JOIN routes r ON r.id=f.route_id WHERE f.id=?", (fid,)).fetchone(), "phát hiện")


@router.get("/{fid}")
def get(fid: str):
    with db.open_db() as conn:
        f = _finding(conn, fid)
        out = dict(f)
        out["static_proof"] = json.loads(f["static_proof"])
        out["detectors"] = json.loads(f["detectors"])
        out["guards"] = json.loads(f["guards"] or "[]")
        rule = catalog.rule(f["rule_id"])
        out["rule"] = {k: rule[k] for k in ("title", "cause", "impact", "fix")}
        out["steps"] = [dict(r) for r in conn.execute(
            "SELECT ord, role, path, line, code, note_vi FROM finding_steps WHERE finding_id=? ORDER BY ord", (fid,))]
        out["patches"] = [patch_json(conn, r) for r in conn.execute(
            "SELECT * FROM patches WHERE finding_id=? ORDER BY created_at DESC, rowid DESC", (fid,))]
        out["ai_runs"] = [{**dict(r), "gate": json.loads(r["gate"]), "sent_slices": json.loads(r["sent_slices"])}
                          for r in conn.execute("SELECT * FROM ai_runs WHERE finding_id=? ORDER BY id DESC", (fid,))]
        t = conn.execute("SELECT decision, note, created_at FROM triage WHERE project_id=? AND fingerprint=?",
                         (f["project_id"], f["fingerprint"])).fetchone()
        out["triage"] = dict(t) if t else None
        return out


@router.post("/{fid}/triage")
def triage(fid: str, body: Triage):
    note = body.note.strip()
    if body.decision and not note:
        raise ApiError(422, "NOTE_REQUIRED", "Cần ghi lý do cho quyết định này.", "Một câu ngắn là đủ.")
    with db.open_db() as conn:
        f = _finding(conn, fid)
        with db.tx(conn):
            if body.decision is None:
                conn.execute("DELETE FROM triage WHERE project_id=? AND fingerprint=?",
                             (f["project_id"], f["fingerprint"]))
                m = json.loads(f["static_proof"])["machine"]
                conn.execute("UPDATE findings SET verdict=?, verdict_source=?, reason_vi=? WHERE id=?",
                             (m["verdict"], m["source"], m["reason"], fid))
            else:
                conn.execute(
                    "INSERT INTO triage(project_id,fingerprint,decision,note,created_at) VALUES(?,?,?,?,?) "
                    "ON CONFLICT DO UPDATE SET decision=excluded.decision, note=excluded.note, "
                    "created_at=excluded.created_at", (f["project_id"], f["fingerprint"], body.decision, note, db.now()))
                conn.execute("UPDATE findings SET verdict=?, verdict_source='human' WHERE id=?",
                             ("false_positive" if body.decision == "false_positive" else "confirmed", fid))
    manager.emit(f["scan_id"], "finding.upsert", {"id": fid})
    return get(fid)


@router.post("/{fid}/verify", status_code=202)
def verify(fid: str):
    with db.open_db() as conn:
        f = _finding(conn, fid)
    manager.submit("verify_one", f["scan_id"], finding_id=fid)
    return {"ok": True}


@router.post("/{fid}/patches", status_code=202)
def new_patch(fid: str, body: NewPatch):
    with db.open_db() as conn:
        f = _finding(conn, fid)
        if f["state"] == "fixed":
            raise ApiError(409, "ALREADY_FIXED", "Lỗi này đã được vá.", "Hoàn tác bản vá trước nếu muốn tạo bản khác.")
    manager.submit("make_patch", f["scan_id"], finding_id=fid, origin=body.origin)
    return {"ok": True}
