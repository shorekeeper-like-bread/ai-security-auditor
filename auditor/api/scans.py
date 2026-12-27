"""Lần quét: chạy, hủy, theo dõi, và mọi dữ liệu để vẽ màn hình kết quả."""
import json
import os
import secrets
import time
from functools import lru_cache
from typing import Literal

from fastapi import APIRouter, Query
from fastapi.responses import HTMLResponse, Response
from pydantic import BaseModel

from .. import db, paths
from ..config import ENGINE_VERSION
from ..intake import textio
from ..models import SEVERITY_ORDER, VERDICT_ORDER, ApiError, found
from ..report import score
from ..worker.manager import manager

router = APIRouter()
OWASP = {
    "A01": "Kiểm soát truy cập hỏng", "A02": "Cấu hình bảo mật sai", "A03": "Chuỗi cung ứng phần mềm",
    "A04": "Lỗi mật mã", "A05": "Chèn mã (Injection)", "A06": "Thiết kế không an toàn",
    "A07": "Lỗi xác thực", "A08": "Toàn vẹn phần mềm, dữ liệu", "A09": "Thiếu nhật ký và cảnh báo",
    "A10": "Xử lý sai tình huống bất thường",
}


class NewScan(BaseModel):
    project_id: str
    mode: Literal["quick", "standard", "deep"]


class Cancel(BaseModel):
    scope: Literal["all", "ai"] = "all"


def _scan(conn, scan_id: str):
    return found(conn.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone(), "lần quét")


def scan_json(conn, row) -> dict:
    d = dict(row)
    for k in ("counts", "coverage", "degraded"):
        d[k] = json.loads(d[k])
    p = conn.execute("SELECT id,name,source_type,source_ref,root_path,is_workspace,offline_only,allow_tests "
                     "FROM projects WHERE id=?", (row["project_id"],)).fetchone()
    d["project"] = dict(p)
    d["now"] = score.of_scan(conn, row["id"], d["coverage"])
    d["stages"] = _stages(conn, row["id"])
    d["seq"] = conn.execute("SELECT COALESCE(MAX(seq),0) FROM scan_events WHERE scan_id=?", (row["id"],)).fetchone()[0]
    return d


def _stages(conn, scan_id: str) -> dict:
    out = {}
    for r in conn.execute("SELECT data FROM scan_events WHERE scan_id=? AND type='stage' ORDER BY seq", (scan_id,)):
        data = json.loads(r[0])
        out[data["stage"]] = data
    return out


def events_after(conn, scan_id: str, after: int) -> list[dict]:
    return [{"v": 1, "seq": r["seq"], "ts": r["ts"], "type": r["type"], "data": json.loads(r["data"])}
            for r in conn.execute("SELECT * FROM scan_events WHERE scan_id=? AND seq>? ORDER BY seq", (scan_id, after))]


@router.post("/api/scans", status_code=202)
def create(body: NewScan):
    with db.open_db() as conn:
        found(conn.execute("SELECT id FROM projects WHERE id=?", (body.project_id,)).fetchone(), "dự án")
        running = conn.execute("SELECT id FROM scans WHERE project_id=? AND status IN ('queued','running')",
                               (body.project_id,)).fetchone()
        if running:
            raise ApiError(409, "ALREADY_RUNNING", "Dự án này đang được quét.", "Đợi xong hoặc hủy lần quét đó.")
        ai = db.get_setting(conn, "ai", {}) if body.mode != "quick" else {}
        scan_id = db.new_id("s_")
        conn.execute("INSERT INTO scans(id,project_id,mode,status,engine_version,provider,model,created_at) "
                     "VALUES(?,?,?,'queued',?,?,?,?)", (scan_id, body.project_id, body.mode, ENGINE_VERSION,
                                                       ai.get("provider"), ai.get("model"), db.now()))
        out = scan_json(conn, _scan(conn, scan_id))
    manager.submit("scan", scan_id)
    return out


@router.get("/api/scans")
def history():
    with db.open_db() as conn:
        return [dict(r) for r in conn.execute(
            "SELECT s.id, s.project_id, p.name AS project, p.source_type, s.mode, s.status, s.score, s.grade, s.error, s.created_at, "
            "s.started_at, s.finished_at, s.model FROM scans s JOIN projects p ON p.id=s.project_id ORDER BY s.created_at DESC LIMIT 300")]


@router.get("/api/scans/{scan_id}")
def get(scan_id: str):
    with db.open_db() as conn:
        return scan_json(conn, _scan(conn, scan_id))


@router.delete("/api/scans/{scan_id}")
def delete(scan_id: str):
    manager.cancel(scan_id)
    with db.open_db() as conn:
        _scan(conn, scan_id)
        conn.execute("DELETE FROM scans WHERE id=?", (scan_id,))
    return {"ok": True}


@router.post("/api/scans/{scan_id}/cancel")
def cancel(scan_id: str, body: Cancel):
    if not manager.cancel(scan_id, body.scope):
        raise ApiError(409, "NOT_RUNNING", "Lần quét này đã dừng.")
    return {"ok": True}


@router.post("/api/scans/{scan_id}/resume", status_code=202)
def resume(scan_id: str):
    with db.open_db() as conn:
        _scan(conn, scan_id)
        # tiến trình cũ có thể chưa thoát hẳn dù đã ghi 'partial': hàng quét chạy từng việc nên việc mới tự đợi. Bấm đúp thì lần sau không khớp dòng nào.
        if not conn.execute("UPDATE scans SET status='queued', error=NULL WHERE id=? AND status='partial' AND mode!='quick'", (scan_id,)).rowcount:
            raise ApiError(409, "NOTHING_TO_RESUME", "Không còn phần AI nào để chạy tiếp.")
    manager.submit("resume_ai", scan_id)
    return {"ok": True}


@router.get("/api/scans/{scan_id}/events")
def events(scan_id: str, after: int = 0):
    with db.open_db() as conn:
        _scan(conn, scan_id)
        return events_after(conn, scan_id, after)


@router.get("/api/scans/{scan_id}/summary")
def summary(scan_id: str):
    with db.open_db() as conn:
        s = scan_json(conn, _scan(conn, scan_id))
        live = "f.scan_id=? AND f.verdict='confirmed' AND f.state='open'"
        owasp = [{"code": r["owasp"], "name": OWASP.get(r["owasp"], r["owasp"]), "count": r["n"], "worst": r["w"]}
                 for r in conn.execute(
                     f"SELECT owasp, COUNT(*) n, severity w, MIN({SEVERITY_ORDER}) FROM findings f WHERE {live} "
                     "GROUP BY owasp ORDER BY n DESC, 4, owasp", (scan_id,))]
        files = [dict(r) for r in conn.execute(
            f"SELECT fi.path, COUNT(*) count, f.severity worst, MIN({SEVERITY_ORDER}) o, SUM(CASE f.severity "
            "WHEN 'critical' THEN 40 WHEN 'high' THEN 15 WHEN 'medium' THEN 5 ELSE 1 END) weight FROM findings f "
            f"JOIN files fi ON fi.id=f.file_id WHERE {live} GROUP BY fi.path ORDER BY weight DESC, fi.path LIMIT 5",
            (scan_id,))]
        worst = conn.execute(f"SELECT id FROM findings f WHERE {live} ORDER BY {SEVERITY_ORDER}, rowid LIMIT 1",
                             (scan_id,)).fetchone()
        trend = [dict(r) for r in conn.execute(
            "SELECT id, created_at, score, grade FROM scans WHERE project_id=? AND score IS NOT NULL "
            "ORDER BY created_at", (s["project_id"],))]
        skipped = [dict(r) for r in conn.execute(
            "SELECT path, status, skip_reason FROM files WHERE scan_id=? AND lang IS NOT NULL AND status!='parsed' "
            "ORDER BY path LIMIT 500", (scan_id,))]
    return {"scan": s, "owasp": owasp, "files": files, "worst": worst["id"] if worst else None,
            "trend": trend[-30:], "skipped": skipped}


@router.get("/api/scans/{scan_id}/findings")
def list_findings(scan_id: str, verdict: str = "", severity: str = "", cwe: str = "", owasp: str = "", q: str = "",
                  cursor: int = 0):
    where, args = ["f.scan_id=?"], [scan_id]
    for col, value in (("f.verdict", verdict), ("f.severity", severity), ("f.cwe", cwe), ("f.owasp", owasp)):
        if value:
            where.append(f"{col} IN ({','.join('?' * len(value.split(',')))})")
            args += value.split(",")
    if q:
        like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        where.append("(fi.path LIKE ? ESCAPE '\\' OR f.title_vi LIKE ? ESCAPE '\\')")
        args += [like, like]
    with db.open_db() as conn:
        _scan(conn, scan_id)
        rows = conn.execute(
            "SELECT f.id, f.rule_id, f.cwe, f.owasp, f.severity, f.title_vi, f.verdict, f.verdict_source, f.state, "
            "f.ai_status, f.start_line, fi.path, t.decision FROM findings f JOIN files fi ON fi.id=f.file_id "
            "JOIN scans s ON s.id=f.scan_id LEFT JOIN triage t ON t.project_id=s.project_id AND "
            f"t.fingerprint=f.fingerprint WHERE {' AND '.join(where)} ORDER BY {VERDICT_ORDER}, "
            f"f.state DESC, {SEVERITY_ORDER}, fi.path, f.start_line LIMIT 201 OFFSET ?", (*args, cursor)).fetchall()
        totals = {r[0]: r[1] for r in conn.execute(
            "SELECT verdict, COUNT(*) FROM findings WHERE scan_id=? GROUP BY verdict", (scan_id,))}
    return {"items": [dict(r) for r in rows[:200]], "next": cursor + 200 if len(rows) > 200 else None,
            "totals": totals}


@lru_cache(maxsize=32)
def _tokens(path: str, sha: str, text: str) -> list[list[list[str]]]:
    from pygments.lexers import TextLexer, get_lexer_for_filename
    from pygments.token import STANDARD_TYPES
    from pygments.util import ClassNotFound
    try:
        lexer = get_lexer_for_filename(os.path.basename(path), stripnl=False, ensurenl=False)
    except ClassNotFound:
        lexer = TextLexer(stripnl=False, ensurenl=False)
    lines: list[list[list[str]]] = [[]]
    for kind, value in lexer.get_tokens(text):
        while kind not in STANDARD_TYPES:
            kind = kind.parent
        for i, part in enumerate(value.split("\n")):
            if i:
                lines.append([])
            if part:
                lines[-1].append([STANDARD_TYPES[kind], part])
    return lines


@router.get("/api/scans/{scan_id}/code")
def code(scan_id: str, path: str, start: int = 1, end: int = 0):
    with db.open_db() as conn:
        s = _scan(conn, scan_id)
        root = conn.execute("SELECT root_path FROM projects WHERE id=?", (s["project_id"],)).fetchone()[0]
        f = conn.execute("SELECT raw_path, sha256 FROM files WHERE scan_id=? AND path=?", (scan_id, path)).fetchone()
    try:
        t = textio.read(paths.inside(root, f["raw_path"] if f and f["raw_path"] else path))
    except (OSError, ValueError) as e:
        raise ApiError(404, "NO_FILE", f"Không mở được {path}.", "File có thể đã bị xóa hoặc đổi tên.") from e
    lines = _tokens(path, t.sha256, t.text)
    start = max(1, start)
    end = min(len(lines), end or len(lines))
    return {"path": path, "total": len(lines), "start": start, "lines": lines[start - 1:end],
            "changed": bool(f and f["sha256"] and f["sha256"] != t.sha256)}


@router.get("/api/scans/{scan_id}/graph")
def graph(scan_id: str, level: Literal["file", "function"] = "file", focus: str = "",
          limit: int = Query(300, ge=10, le=300)):
    from ..report.graph import build
    with db.open_db() as conn:
        _scan(conn, scan_id)
        return build(conn, scan_id, level, focus, limit)


_MEDIA = {"html": "text/html; charset=utf-8", "md": "text/markdown; charset=utf-8", "json": "application/json"}
_tickets: dict[str, tuple[str, float]] = {}


@router.get("/api/scans/{scan_id}/report")
def report(scan_id: str, format: Literal["html", "md", "json"] = "html"):
    from ..report.export import render
    with db.open_db() as conn:
        _scan(conn, scan_id)
        return Response(render(conn, scan_id, format), media_type=_MEDIA[format])


@router.post("/api/scans/{scan_id}/print")
def print_ticket(scan_id: str):
    """Vé dùng một lần để mở báo cáo ở thẻ mới, vì thẻ mới không gửi được token."""
    for old in [t for t, (_, exp) in _tickets.items() if exp < time.time()]:
        _tickets.pop(old, None)
    ticket = secrets.token_urlsafe(24)
    _tickets[ticket] = (scan_id, time.time() + 60)
    return {"url": f"/print/{ticket}"}


@router.get("/print/{ticket}", response_class=HTMLResponse)
def print_view(ticket: str):
    from ..report.export import render
    scan_id, expires = _tickets.pop(ticket, ("", 0))
    if expires < time.time():
        raise ApiError(404, "EXPIRED", "Liên kết này đã hết hạn.", "Mở lại báo cáo từ màn hình Lịch sử.")
    with db.open_db() as conn:
        html = render(conn, scan_id, "html")
    return HTMLResponse(html, headers={"content-security-policy":
                                       "default-src 'none'; style-src 'unsafe-inline'; img-src data:; "
                                       "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"})


@router.get("/api/compare")
def compare(a: str, b: str):
    """So hai lần quét theo dấu vân tay: a là lần cũ, b là lần mới."""
    cols = ("SELECT f.fingerprint, f.id, f.title_vi, f.severity, f.verdict, f.state, f.start_line, fi.path FROM findings f "
            "JOIN files fi ON fi.id=f.file_id WHERE f.scan_id=? AND f.verdict!='false_positive' "
            f"ORDER BY {SEVERITY_ORDER}, fi.path")
    with db.open_db() as conn:
        sa, sb = scan_json(conn, _scan(conn, a)), scan_json(conn, _scan(conn, b))
        old = {r["fingerprint"]: dict(r) for r in conn.execute(cols, (a,))}
        new = {r["fingerprint"]: dict(r) for r in conn.execute(cols, (b,)) if r["state"] == "open"}
    return {"a": sa, "b": sb, "fixed": [v for k, v in old.items() if k not in new],
            "new": [v for k, v in new.items() if k not in old], "same": [v for k, v in new.items() if k in old]}
