"""Xuất báo cáo HTML một file, Markdown, JSON. Mọi đoạn mã đều đã che khóa."""
import json
from pathlib import Path

from jinja2 import Environment, FileSystemLoader

from .. import db
from ..config import VERSION
from ..models import SEVERITY_ORDER, VERDICT_ORDER
from ..scan import catalog
from ..scan.secret_rules import redact

SEV = {"critical": "Nghiêm trọng", "high": "Cao", "medium": "Trung bình", "low": "Thấp"}
VERDICT = {"confirmed": "Đã xác minh", "needs_review": "Cần xem xét", "false_positive": "Báo động giả"}
SOURCE = {"static": "phân tích tĩnh", "ai": "AI", "static+ai": "phân tích tĩnh và AI", "human": "người dùng"}
MODE = {"quick": "Quét nhanh", "standard": "Kiểm toán chuẩn", "deep": "Kiểm toán sâu"}
ROLE = {"source": "Đầu vào", "propagation": "Trung gian", "guard": "Lớp bảo vệ", "sink": "Điểm nhạy cảm"}
DECISION = {"confirmed": "đúng là lỗi", "false_positive": "báo động giả", "accepted_risk": "chấp nhận rủi ro"}
_env = Environment(loader=FileSystemLoader(Path(__file__).parent), autoescape=lambda name: bool(name) and ".html" in name,
                   trim_blocks=True, lstrip_blocks=True)


def collect(conn, scan_id: str) -> dict:
    from ..api.scans import OWASP, scan_json
    s = scan_json(conn, conn.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone())
    items = []
    for f in conn.execute(f"SELECT f.*, fi.path, t.decision, t.note FROM findings f JOIN files fi ON fi.id=f.file_id JOIN scans s ON s.id=f.scan_id "
                          "LEFT JOIN triage t ON t.project_id=s.project_id AND t.fingerprint=f.fingerprint WHERE f.scan_id=? "
                          f"ORDER BY {VERDICT_ORDER}, {SEVERITY_ORDER}, fi.path, f.start_line", (scan_id,)).fetchall():
        rule = catalog.rule(f["rule_id"])
        patch = conn.execute("SELECT status, origin, diff, explanation_vi FROM patches WHERE finding_id=? ORDER BY status='applied' DESC, "
                             "created_at DESC, rowid DESC LIMIT 1", (f["id"],)).fetchone()
        items.append({
            "id": f["id"], "rule": f["rule_id"], "title": f["title_vi"], "cwe": f["cwe"], "owasp": f["owasp"], "severity": f["severity"],
            "verdict": f["verdict"], "decided_by": f["verdict_source"], "state": f["state"], "file": f["path"], "line": f["start_line"],
            "reason": redact(f["reason_vi"]), "cause": rule["cause"], "impact": rule["impact"], "fix": rule["fix"],
            "decision": f["decision"], "note": f["note"],
            "steps": [{**dict(r), "code": redact(r["code"])} for r in conn.execute(
                "SELECT role, path AS file, line, code, note_vi AS note FROM finding_steps WHERE finding_id=? ORDER BY ord", (f["id"],))],
            "patch": {**dict(patch), "diff": redact(patch["diff"])} if patch else None})
    return {"tool": f"AI Security Auditor {VERSION}", "exported_at": db.now(), "project": s["project"]["name"], "mode": s["mode"],
            "scanned_at": s["created_at"], "status": s["status"], "note": s["error"], "score_at_scan": s["score"], "score": s["now"], "coverage": s["coverage"],
            "degraded": s["degraded"], "model": s["model"] if s["tokens_in"] else None, "owasp_names": OWASP, "findings": items}


def render(conn, scan_id: str, fmt: str) -> str:
    data = collect(conn, scan_id)
    if fmt == "json":
        return json.dumps(data, ensure_ascii=False, indent=2)
    names = {"SEV": SEV, "VERDICT": VERDICT, "SOURCE": SOURCE, "MODE": MODE, "ROLE": ROLE, "DECISION": DECISION}
    return _env.get_template(f"report.{fmt}.j2").render(d=data, **names)
