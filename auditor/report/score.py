"""Chấm điểm: chỉ lỗi đã xác minh đang mở mới trừ đủ điểm, mục cần xem xét trừ nhẹ."""
from ..config import SEVERITIES, WEIGHTS

_BANDS = ((90, "A"), (80, "B"), (65, "C"), (50, "D"), (30, "E"), (0, "F"))
_CAPS = {"critical": "E", "high": "C", "medium": "B"}


def compute(confirmed: dict[str, int], review: dict[str, int], coverage: dict) -> dict:
    lost = sum(WEIGHTS[s] * confirmed.get(s, 0) for s in SEVERITIES)
    soft = min(15, sum(WEIGHTS[s] * review.get(s, 0) for s in SEVERITIES) * 0.2)
    score = max(0, round(100 - lost - soft))
    grade = next(g for floor, g in _BANDS if score >= floor)
    capped = None
    for sev in SEVERITIES[:3]:
        if confirmed.get(sev) and grade < _CAPS[sev]:
            grade, capped = _CAPS[sev], sev
            break
    total, done = coverage.get("source_files", 0), coverage.get("analyzed_files", 0)
    enough = total > 0 and done >= 0.8 * total
    return {"score": score if enough else None, "grade": grade if enough else None, "capped_by": capped,
            "enough": enough}


def of_scan(conn, scan_id: str, coverage: dict) -> dict:
    """Điểm hiện tại của một lần quét, đã tính các bản vá áp dụng và quyết định của người dùng."""
    confirmed, review, filtered = {}, {}, {}
    accepted = fixed = 0
    for r in conn.execute(
        "SELECT f.severity, f.verdict, f.state, f.verdict_source AS src, t.decision, COUNT(*) AS n FROM findings f "
        "JOIN scans s ON s.id=f.scan_id LEFT JOIN triage t ON t.project_id=s.project_id "
        "AND t.fingerprint=f.fingerprint WHERE f.scan_id=? GROUP BY 1,2,3,4,5", (scan_id,)
    ):
        if r["verdict"] == "false_positive":
            filtered[r["src"]] = filtered.get(r["src"], 0) + r["n"]
        elif r["state"] == "fixed":
            fixed += r["n"]
        elif r["decision"] == "accepted_risk":
            accepted += r["n"]
        else:
            bucket = confirmed if r["verdict"] == "confirmed" else review
            bucket[r["severity"]] = bucket.get(r["severity"], 0) + r["n"]
    return {**compute(confirmed, review, coverage),
            "confirmed": {s: confirmed.get(s, 0) for s in SEVERITIES}, "review": sum(review.values()),
            "filtered": filtered, "accepted": accepted, "fixed": fixed}
