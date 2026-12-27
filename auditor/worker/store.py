"""Ghi kết quả phân tích vào SQLite, và cập nhật lại sau khi mã thay đổi vì vá hoặc hoàn tác."""
import json
from collections import defaultdict

from .. import db
from ..intake.walker import LANG_NAMES, REASONS
from ..report import score
from ..scan import catalog
from ..scan.secret_rules import redact
from ..verify.static import FINAL

_NOT_COUNTED = {"gitignore", "minified"}     # bỏ qua có chủ ý, không tính là thiếu độ phủ


def save_index(conn, scan_id: str, engine) -> dict:
    """Lưu file, hàm, lời gọi, endpoint. Trả bảng tra id cho findings."""
    p = engine.p
    rows = [(scan_id, f.rel, f.raw if f.raw != f.rel else None, f.lang, f.sha, f.size, len(f.lines), f.status, f.reason)
            for f in p.files.values()]
    rows += [(scan_id, rel, None, lang, None, None, None, "skipped", REASONS.get(why, why)) for rel, lang, why in p.walk.skipped]
    conn.executemany("INSERT INTO files(scan_id,path,raw_path,lang,sha256,size,loc,status,skip_reason) VALUES(?,?,?,?,?,?,?,?,?) "
                     "ON CONFLICT(scan_id,path) DO UPDATE SET sha256=excluded.sha256, size=excluded.size, loc=excluded.loc, "
                     "status=excluded.status, skip_reason=excluded.skip_reason", rows)
    conn.execute("DELETE FROM symbols WHERE scan_id=?", (scan_id,))
    file_ids = {r["path"]: r["id"] for r in conn.execute("SELECT id, path FROM files WHERE scan_id=?", (scan_id,))}
    first = conn.execute("SELECT COALESCE(MAX(id),0)+1 FROM symbols").fetchone()[0]
    symbols, rows = {}, []
    for f in p.code:
        for fn in f.module.funcs.values():
            symbols[f.rel, fn.qual] = first + len(rows)
            rows.append((first + len(rows), scan_id, file_ids[f.rel], fn.qual, fn.kind, json.dumps([x.name for x in fn.params]),
                         fn.line, fn.end_line))
    conn.executemany("INSERT INTO symbols(id,scan_id,file_id,qualname,kind,params,start_line,end_line) VALUES(?,?,?,?,?,?,?,?)", rows)
    conn.executemany("INSERT INTO call_edges(scan_id,caller_id,callee_id,callee_name,line,confidence) VALUES(?,?,?,?,?,?)", [
        (scan_id, symbols[rel, qual], symbols.get((rel2, qual2)), qual2, line, sure if (rel2, qual2) in symbols else "external")
        for (rel, qual, rel2, qual2), (line, sure) in engine.edges.items() if (rel, qual) in symbols])
    routes = {}
    for r in engine.routes:
        if (r.rel, r.qual) in symbols:
            cur = conn.execute("INSERT INTO routes(scan_id,symbol_id,method,path,framework,guards,writes) VALUES(?,?,?,?,?,?,?)",
                               (scan_id, symbols[r.rel, r.qual], r.method, r.path, r.framework, db.dumps(r.guards), bool(r.writes)))
            routes[r.id] = cur.lastrowid
    return {"files": file_ids, "symbols": symbols, "routes": routes}


def coverage(project) -> dict:
    source = [f for f in project.files.values() if f.lang]
    missed = [x for x in project.walk.skipped if x[2] not in _NOT_COUNTED]
    langs = defaultdict(int)
    for f in source:
        langs[LANG_NAMES[f.lang]] += 1
    deep = {LANG_NAMES[k] for k in catalog.DEEP}
    return {"source_files": len(source) + len(missed), "analyzed_files": sum(f.module is not None for f in source),
            "functions": sum(len(f.module.funcs) - 1 for f in project.code), "lines": sum(len(f.lines) for f in project.code),
            "languages": [{"name": k, "files": n, "level": "A" if k in deep else "B"} for k, n in sorted(langs.items(), key=lambda x: -x[1])],
            "skipped_dirs": [[d, REASONS.get(why, why)] for d, why in project.walk.skipped_dirs[:200]]}


def _columns(scan_id, ids, f) -> dict:
    rule = catalog.rule(f.rule)
    route = ids["routes"].get(f.route.id) if f.route else None
    return {"scan_id": scan_id, "fingerprint": f.fingerprint, "rule_id": f.rule, "cwe": rule["cwe"], "owasp": rule["owasp"],
            "severity": f.severity, "title_vi": rule["title"], "file_id": ids["files"][f.rel], "start_line": f.line, "end_line": f.end_line,
            "symbol_id": ids["symbols"].get((f.rel, f.qual)), "route_id": route, "detectors": json.dumps(f.detectors),
            "static_verdict": f.verdict, "impact_vi": rule["impact"]}


def _proof(f) -> str:
    return db.dumps({**f.proof, "machine": {"verdict": FINAL[f.verdict], "source": "static", "reason": f.reason}})


def _steps(conn, fid: str, project, f) -> None:
    conn.execute("DELETE FROM finding_steps WHERE finding_id=?", (fid,))
    conn.executemany("INSERT INTO finding_steps(finding_id,ord,role,path,line,code,note_vi) VALUES(?,?,?,?,?,?,?)", [
        (fid, i, role, rel, line, redact(project.line(rel, line))[:300], note) for i, (role, rel, line, note) in enumerate(f.steps, 1)])


def add_finding(conn, scan_id: str, project_id: str, project, ids, f) -> str:
    fid = db.new_id("f_")
    row = {"id": fid, **_columns(scan_id, ids, f), "static_proof": _proof(f), "verdict": FINAL[f.verdict], "verdict_source": "static",
           "reason_vi": f.reason}
    t = conn.execute("SELECT decision FROM triage WHERE project_id=? AND fingerprint=?", (project_id, f.fingerprint)).fetchone()
    if t:       # người dùng đã kết luận ở lần quét trước
        row |= {"verdict": "false_positive" if t["decision"] == "false_positive" else "confirmed", "verdict_source": "human"}
    conn.execute(f"INSERT INTO findings({','.join(row)}) VALUES({','.join('?' * len(row))})", tuple(row.values()))
    _steps(conn, fid, project, f)
    return fid


def sync(conn, scan_id: str, project_id: str, engine, found: list, semgrep_ok=True) -> dict:
    """Khớp kết quả phân tích lại với các phát hiện đã lưu. Trả số lỗi mới xuất hiện và mã các phát hiện đã đổi."""
    ids = save_index(conn, scan_id, engine)
    patched = {r[0] for r in conn.execute("SELECT DISTINCT p.finding_id FROM patches p JOIN findings f ON f.id=p.finding_id "
                                          "WHERE f.scan_id=? AND p.status='applied'", (scan_id,))}
    rows = [dict(r) for r in conn.execute("SELECT f.*, fi.path FROM findings f JOIN files fi ON fi.id=f.file_id WHERE f.scan_id=? "
                                          "ORDER BY f.start_line", (scan_id,))]
    by_print = {f.fingerprint: f for f in found}
    pairs, rest = [], []
    for r in rows:
        f = by_print.pop(r["fingerprint"], None) if r["id"] not in patched else None
        pairs.append((r, f)) if f else rest.append(r)
    spare = defaultdict(list)       # hai dòng giống hệt nhau: vá một dòng thì dòng kia đổi số thứ tự trong dấu vân tay
    for f in by_print.values():
        if f.verdict != "safe":
            spare[f.rule, f.rel].append(f)
    changed = []
    for r in rest:
        if r["detectors"] == '["semgrep"]' and not semgrep_ok:      # không hỏi lại được thì giữ nguyên, đừng coi là đã sửa
            continue
        near = spare[r["rule_id"], r["path"]] if r["id"] not in patched and r["static_verdict"] != "safe" else []
        if near:
            pairs.append((r, near.pop(0)))
        elif r["static_verdict"] != "safe" and r["state"] != "fixed":
            conn.execute("UPDATE findings SET state='fixed' WHERE id=?", (r["id"],))
            changed.append(r["id"])
    for r, f in pairs:
        cols = _columns(scan_id, ids, f)
        cols.pop("fingerprint")
        cols["state"] = "open"
        if f.detectors == ["builtin"]:
            cols.pop("detectors")       # lần phân tích lại không hỏi Semgrep, giữ ghi nhận cũ
        if f.verdict != r["static_verdict"]:
            cols["static_proof"] = _proof(f)
            if r["verdict_source"] != "human":
                cols |= {"verdict": FINAL[f.verdict], "verdict_source": "static", "reason_vi": f.reason}
        conn.execute(f"UPDATE findings SET {','.join(k + '=?' for k in cols)} WHERE id=?", (*cols.values(), r["id"]))
        _steps(conn, r["id"], engine.p, f)
        if r["state"] != "open" or f.verdict != r["static_verdict"] or f.line != r["start_line"]:
            changed.append(r["id"])
    fresh = [f for group in spare.values() for f in group]
    changed += [add_finding(conn, scan_id, project_id, engine.p, ids, f) for f in fresh]
    return {"new": len(fresh), "changed": changed}


def close_score(conn, scan_id: str) -> dict:
    """Chốt điểm lúc quét xong."""
    cov = json.loads(conn.execute("SELECT coverage FROM scans WHERE id=?", (scan_id,)).fetchone()[0])
    now = score.of_scan(conn, scan_id, cov)
    conn.execute("UPDATE scans SET score=?, grade=?, counts=? WHERE id=?", (now["score"], now["grade"], db.dumps(now), scan_id))
    return now


def current_score(conn, scan_id: str) -> dict:
    return score.of_scan(conn, scan_id, json.loads(conn.execute("SELECT coverage FROM scans WHERE id=?", (scan_id,)).fetchone()[0]))


