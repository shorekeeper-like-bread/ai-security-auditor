"""Tạo, áp dụng, hoàn tác bản vá trên đĩa. Luôn có bản sao lưu trước khi ghi."""
import json
import os
import shutil

from .. import db, paths
from ..intake import textio
from . import edits as ed
from . import gate, templates, testrun


class PatchError(Exception):
    def __init__(self, code: str, message: str, **extra):
        super().__init__(message)
        self.code, self.extra = code, extra


def shared_lines(conn, scan_id: str, skip: str = "") -> dict[str, set]:
    """Dòng import và dòng .env.example mà các bản vá đang áp dụng đã thêm vào từng file."""
    out: dict[str, set] = {}
    for r in conn.execute("SELECT p.id, p.edits FROM patches p JOIN findings f ON f.id=p.finding_id WHERE p.status='applied' AND "
                          "f.scan_id IN (SELECT id FROM scans WHERE project_id=(SELECT project_id FROM scans WHERE id=?))", (scan_id,)):
        if r["id"] != skip:
            for e in json.loads(r["edits"]):
                if e["kind"] == "ensure" and e.get("added"):
                    out.setdefault(e["file"], set()).add(e["line"])
    return out


def save(conn, finding_id: str, origin: str, edits: list, trial, note: str, test=None, framework=None, pid: str = "", status: str = "") -> str:
    """Thêm bản vá mới, hoặc cập nhật bản vá cũ sau khi file đổi."""
    status = status or ("verified" if trial.ok else "suggestion")
    new = not pid
    pid = pid or db.new_id("pt_")
    with db.tx(conn):
        if new:
            conn.execute("INSERT INTO patches(id,finding_id,origin,status,edits,diff,explanation_vi,test_code,test_framework,gate,created_at) "
                         "VALUES(?,?,?,?,?,?,?,?,?,?,?)", (pid, finding_id, origin, status, db.dumps(edits), trial.diff, note, test, framework,
                                                          db.dumps(trial.checks), db.now()))
        else:
            conn.execute("UPDATE patches SET status=?, edits=?, diff=?, gate=? WHERE id=?",
                         (status, db.dumps(edits), trial.diff, db.dumps(trial.checks), pid))
            conn.execute("DELETE FROM patch_files WHERE patch_id=?", (pid,))
        conn.executemany("INSERT INTO patch_files(patch_id,path,before_sha,after_sha,encoding,eol) VALUES(?,?,?,?,?,?)",
                         [(pid, f["path"], f["before_sha"], f["after_sha"], f["encoding"], f["eol"]) for f in trial.files])
    return pid


def from_template(conn, scan_id: str, engine, base: list, finding, finding_id: str) -> str | None:
    """Tạo bản vá theo khuôn cho một phát hiện. None khi không có khuôn phù hợp."""
    fix = templates.make(engine.p, engine, finding) if "builtin" in finding.detectors else None
    if fix is None:
        return None
    todo = gate.edits_of(engine.p, fix)
    trial = gate.trial(engine.p, base, finding, todo, shared_lines(conn, scan_id))
    return save(conn, finding_id, "template", todo, trial, fix.note, fix.test, fix.framework)



def _disk(root: str, project, rel: str) -> str:
    return paths.inside(root, project.files[rel].raw if rel in project.files else rel)


def apply(conn, patch, project, run_tests: bool, log=lambda text: None) -> dict:
    """Ghi bản vá vào mã nguồn. Trả {tests}. Mọi lỗi đều để lại file như cũ."""
    pid, root = patch["id"], project.root
    saved = {r["path"]: r for r in conn.execute("SELECT * FROM patch_files WHERE patch_id=?", (pid,))}
    for rel, r in saved.items():
        try:
            now = textio.sha(textio.read_bytes(_disk(root, project, rel)))
        except FileNotFoundError:
            now = ""
        if now != r["before_sha"]:
            raise PatchError("FILE_CHANGED", f"{rel} đã thay đổi từ lúc tạo bản vá. Hãy tạo lại bản vá.")
    todo = json.loads(patch["edits"])
    data, _, files = gate.patched(project, todo, shared_lines(conn, patch["scan_id"], pid))
    result = {"tests": None}
    if run_tests:
        log("Đang chạy bộ test của dự án trên bản sao, trước và sau khi vá")
        pair = testrun.compare(root, data)
        if pair is None:
            raise PatchError("NO_TESTS", "Không nhận ra bộ test của dự án (hỗ trợ pytest, jest, node --test). Chưa thay đổi file nào.")
        with db.tx(conn):
            for phase, t in zip(("before", "after"), pair):
                conn.execute("INSERT INTO test_runs(patch_id,phase,command,exit_code,passed,failed,failed_ids,duration_ms,output_tail,created_at) "
                             "VALUES(?,?,?,?,?,?,?,?,?,?)", (pid, phase, t.command, t.code, len(t.passed), len(t.failed),
                                                            db.dumps(sorted(t.failed)[:50]), t.ms, t.tail, db.now()))
        worse = testrun.broken(*pair)
        result["tests"] = {"passed": len(pair[1].passed), "failed": len(pair[1].failed), "broken": worse[:20], "ran": bool(pair[0].passed or pair[0].failed)}
        if worse:
            raise PatchError("TESTS_BROKE", f"Bản vá làm hỏng {len(worse)} test đang chạy tốt, nên chưa áp dụng: {', '.join(worse[:3])}")
        if not result["tests"]["ran"]:
            raise PatchError("TESTS_NOT_RUN", "Bộ test không chạy được nên chưa kiểm được bản vá. Chưa thay đổi file nào.")
    folder = paths.sub("backups") / pid
    shutil.rmtree(folder, ignore_errors=True)
    folder.mkdir(parents=True)
    backups, written = {}, []
    for i, f in enumerate(files):
        if f["before_sha"]:
            b = folder / f"{i}_{os.path.basename(f['path'])}"
            textio.write_atomic(b, textio.read_bytes(_disk(root, project, f["path"])))
            backups[f["path"]] = str(b)
    try:
        for f in files:
            written.append(f["path"])
            textio.write_atomic(_disk(root, project, f["path"]), data[f["path"]])
    except OSError as e:
        for rel in written:
            _restore(_disk(root, project, rel), backups.get(rel))
        raise PatchError("WRITE_FAILED", f"Không ghi được {written[-1]} ({e.strerror}). Đã trả lại nguyên trạng.") from e
    with db.tx(conn):
        conn.execute("UPDATE patches SET status='applied', edits=?, applied_at=?, rolled_back_at=NULL WHERE id=?", (db.dumps(todo), db.now(), pid))
        conn.execute("DELETE FROM patch_files WHERE patch_id=?", (pid,))
        conn.executemany("INSERT INTO patch_files(patch_id,path,before_sha,after_sha,backup_path,encoding,eol) VALUES(?,?,?,?,?,?,?)", [
            (pid, f["path"], f["before_sha"], f["after_sha"], backups.get(f["path"]), f["encoding"], f["eol"]) for f in files])
    result["files"] = [f["path"] for f in files]
    return result


def _restore(target: str, backup: str | None) -> None:
    if backup:
        textio.write_atomic(target, textio.read_bytes(backup))
    elif os.path.exists(target):        # file do chính bản vá tạo ra
        os.unlink(target)


def rollback(conn, patch, project, force: bool) -> dict:
    """Trả mã về như trước bản vá. Các bản vá khác trên cùng file vẫn được giữ."""
    pid, root = patch["id"], project.root
    todo = json.loads(patch["edits"])
    shared = shared_lines(conn, patch["scan_id"], pid)
    plan: list[tuple[str, bytes | None]] = []
    for r in conn.execute("SELECT * FROM patch_files WHERE patch_id=?", (pid,)).fetchall():
        rel, full = r["path"], _disk(root, project, r["path"])
        old = textio.read_bytes(r["backup_path"]) if r["backup_path"] and os.path.exists(r["backup_path"]) else None
        try:
            t = textio.read(full)
        except FileNotFoundError:
            if not force:
                raise PatchError("ROLLBACK_CONFLICT", f"{rel} đã bị xóa sau khi vá.", file=rel) from None
            plan.append((full, old))
            continue
        lines = shared.get(rel, set())
        mine = [e for e in todo if e["file"] == rel]
        keeps = any(e["kind"] == "ensure" and e.get("added") and e["line"] in lines for e in mine)
        if t.sha256 == r["after_sha"] and not keeps:
            plan.append((full, old))
            continue
        try:
            raw = ed.reverse(t.raw, r["eol"], mine, lines)
            made = conn.execute("SELECT 1 FROM patch_files WHERE path=? AND before_sha='' AND patch_id IN (SELECT p.id FROM patches p JOIN "
                                "findings f ON f.id=p.finding_id WHERE f.scan_id=?)", (rel, patch["scan_id"])).fetchone()
            plan.append((full, None if not raw and made else t.encode(raw)))
        except ed.Conflict:
            if not force:
                raise PatchError("ROLLBACK_CONFLICT", f"Đoạn đã vá trong {rel} vừa được sửa lại. Khôi phục cả file sẽ mất phần sửa đó.",
                                 file=rel) from None
            if old is None:
                raise PatchError("NO_BACKUP", f"Không còn bản sao lưu của {rel}.") from None
            plan.append((full, old))
    done = []
    try:
        for full, data in plan:
            done.append((full, textio.read_bytes(full) if os.path.exists(full) else None))
            if data is None:
                if os.path.exists(full):
                    os.unlink(full)
            else:
                textio.write_atomic(full, data)
    except OSError as e:
        for full, data in done:
            if data is not None:
                textio.write_atomic(full, data)
        raise PatchError("WRITE_FAILED", f"Không ghi được {os.path.basename(full)} ({e.strerror}). Mã vẫn như trước khi hoàn tác.") from e
    conn.execute("UPDATE patches SET status='rolled_back', rolled_back_at=? WHERE id=?", (db.now(), pid))
    return {"files": [r[0] for r in conn.execute("SELECT path FROM patch_files WHERE patch_id=?", (pid,))]}


def refresh(conn, scan_id: str, engine, base: list, touched: list[str]) -> None:
    """Sau khi file đổi, dựng lại các bản vá chưa áp dụng trên cùng file để nút áp dụng vẫn dùng được."""
    marks = ",".join("?" * len(touched))
    rows = conn.execute(f"SELECT DISTINCT p.*, f.fingerprint, f.rule_id, f.state, fi.path FROM patches p JOIN findings f ON f.id=p.finding_id "
                        f"JOIN files fi ON fi.id=f.file_id JOIN patch_files pf ON pf.patch_id=p.id WHERE f.scan_id=? AND p.status!='applied' "
                        f"AND f.state='open' AND pf.path IN ({marks})", (scan_id, *touched)).fetchall()
    by_print = {f.fingerprint: f for f in base if f.verdict != "safe"}
    for r in rows:
        target = by_print.get(r["fingerprint"]) or next((f for f in base if f.verdict != "safe" and (f.rule, f.rel) == (r["rule_id"], r["path"])), None)
        if target is None:
            continue
        fix = templates.make(engine.p, engine, target) if r["origin"] == "template" else None
        todo = gate.edits_of(engine.p, fix) if fix else [
            {k: e[k] for k in ("file", "kind", "old", "new", "line", "mode") if k in e} for e in json.loads(r["edits"])]
        trial = gate.trial(engine.p, base, target, todo, shared_lines(conn, scan_id))
        save(conn, r["finding_id"], r["origin"], todo, trial, "", pid=r["id"],
             status=("rolled_back" if r["status"] == "rolled_back" else "verified") if trial.ok else "suggestion")
