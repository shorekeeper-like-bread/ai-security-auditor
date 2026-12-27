"""Các bước của một lần quét và các việc lẻ trên kết quả quét. Chạy trong tiến trình riêng."""
import json
import os
import time

from .. import db, paths
from ..fix import apply as patching
from ..index.project import load, prune_cache
from ..intake import git_clone, zip_safe
from ..scan.engine import analyze
from ..verify.static import judge
from . import store

PATCH_LIMIT, PATCH_SECONDS = 40, 45     # bản vá dựng sẵn khi quét; phần còn lại dựng khi người dùng mở phát hiện
_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


class Stop(Exception):
    """Dừng có lý do rõ ràng cho người dùng."""


class Run:
    def __init__(self, conn, ev, scan_id: str):
        self.conn, self.ev, self.scan_id = conn, ev, scan_id
        self.scan = dict(conn.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone())
        self.project = dict(conn.execute("SELECT * FROM projects WHERE id=?", (self.scan["project_id"],)).fetchone())
        self.root = self.project["root_path"]
        self.degraded: list[str] = json.loads(self.scan["degraded"])
        self.t0 = time.monotonic()

    # ================= quét =================
    def full_scan(self) -> None:
        self.conn.execute("UPDATE scans SET status='running', started_at=? WHERE id=?", (db.now(), self.scan_id))
        self.prepare()
        p, engine, found = self.map_and_scan()
        ids = self.keep(p, engine, found)
        waiting = self.review(engine, ids)
        self.patches(engine, found, ids)
        prune_cache()
        self.finish("partial" if waiting else "done", waiting or None)

    def prepare(self) -> None:
        src = self.project["source_type"]
        if os.path.isdir(paths.io_path(self.root)):
            return
        self.step(0, "running")
        if src == "zip":
            n = zip_safe.extract(self.root + ".zip", self.root, lambda i, total: self.ev.progress(5 * i / total))
            os.unlink(self.root + ".zip")
            self.step(0, "done", f"đã giải nén {n:,} file".replace(",", "."))
        elif src == "git":
            try:
                git_clone.clone(self.project["source_ref"], self.root, lambda t: self.ev.log(t, often=True))
            except git_clone.CloneError as e:
                raise Stop(str(e)) from e
            self.step(0, "done", "đã tải mã về")
        else:
            raise Stop(f"Không còn thấy thư mục {self.root}.")

    def map_and_scan(self):
        start = time.monotonic()
        self.step(1, "running")

        def on_file(i, total, rel):
            self.ev.progress(5 + 20 * i / max(total, 1))
            self.ev.log(f"Đang đọc {rel}", often=True)
        p = load(self.root, on_file)
        cov = store.coverage(p)
        self.conn.execute("UPDATE scans SET coverage=? WHERE id=?", (db.dumps(cov), self.scan_id))
        self.step(1, "done", f"{len(p.code)} file, {cov['functions']} hàm")
        self.step(2, "running")

        def on_func(done, total, rel):
            self.ev.progress(25 + 25 * done / max(total, 1))
            self.ev.log(f"Đang theo dõi dữ liệu trong {rel}", often=True)
        engine = analyze(p, lambda t: self.ev.log(t), on_func)
        for text in engine.errors[:50]:
            self.ev.log(text, "warn")
        if engine.errors:
            self.degrade(f"{len(engine.errors)} hàm quá phức tạp, chỉ phân tích được một phần")
        found = judge(engine)
        size = sum(f.size for f in p.code)
        if size > 1_000_000:
            db.set_setting(self.conn, "scan_speed", round(size / (time.monotonic() - start)))
        found = self.semgrep(p, found)
        self.step(2, "done", f"{len(found)} điểm cần kiểm tra, {len(engine.routes)} endpoint")
        return p, engine, found

    def semgrep(self, p, found: list) -> list:
        from ..system import semgrep_exe
        if not semgrep_exe():
            self.semgrep_ok = False
            return found
        from ..scan import semgrep
        try:
            return semgrep.merge(p, found, semgrep.run(self.root, p))
        except semgrep.Failed as e:
            self.semgrep_ok = False
            self.degrade(f"Semgrep không chạy được: {e}")
            return found

    def keep(self, p, engine, found: list) -> dict[str, object]:
        """Lưu bản đồ mã và kết luận tĩnh. Trả {mã phát hiện: phát hiện}."""
        self.step(3, "running")
        self.ev.progress(50, force=True)
        with db.tx(self.conn):
            ids = store.save_index(self.conn, self.scan_id, engine)
            out = {store.add_finding(self.conn, self.scan_id, self.project["id"], p, ids, f): f for f in found}
        for i, f in enumerate(found):
            if f.verdict == "safe":
                self.ev.log(f"Đã loại: {f.rel}:{f.line} ({f.title}). {f.reason}", often=True, file=f.rel, line=f.line)
            elif f.verdict == "confirmed":
                self.ev.log(f"Đã xác minh: {f.title} tại {f.rel}:{f.line}", "warn", often=i > 200, file=f.rel, line=f.line)
        self.ev.emit("findings.ready", total=len(out))
        return out

    def review(self, engine, ids: dict) -> str:
        """Nhờ AI xem các phát hiện đã xác minh và chưa rõ. Trả lý do nếu còn phần chưa làm."""
        def count(where):       # đếm trong CSDL để đúng cả khi chạy tiếp phần còn lại
            return self.conn.execute(f"SELECT COUNT(*) FROM findings WHERE scan_id=? AND {where}", (self.scan_id,)).fetchone()[0]
        safe = count("static_verdict='safe'")
        if self.scan["mode"] == "quick":
            self.step(3, "done", f"{len(ids)} điểm, đã loại {safe} báo động giả bằng phân tích tĩnh")
            return ""
        from ..verify import agent
        todo = sorted(((fid, f) for fid, f in ids.items() if f.verdict != "safe"), key=lambda x: (_ORDER[x[1].severity], x[1].rel, x[1].line))
        _, reason = agent.review(self, engine, todo)
        seen, total = count("ai_status IN ('ok','rejected')"), count("static_verdict!='safe'")
        self.step(3, "partial" if reason else "done", f"AI đã xem {seen}/{total}, phân tích tĩnh đã loại {safe} báo động giả")
        return reason

    def patches(self, engine, found: list, ids: dict) -> None:
        self.step(4, "running")
        live = {r[0] for r in self.conn.execute("SELECT id FROM findings WHERE scan_id=? AND verdict='confirmed' AND state='open'", (self.scan_id,))}
        have = {r[0] for r in self.conn.execute("SELECT finding_id FROM patches p JOIN findings f ON f.id=p.finding_id WHERE f.scan_id=?", (self.scan_id,))}
        todo = sorted(((fid, f) for fid, f in ids.items() if fid in live and fid not in have), key=lambda x: _ORDER[x[1].severity])
        start, made = time.monotonic(), 0
        for i, (fid, f) in enumerate(todo[:PATCH_LIMIT]):
            if time.monotonic() - start > PATCH_SECONDS:
                break
            self.ev.progress(90 + 10 * i / len(todo))
            self.ev.log(f"Đang dựng bản vá cho {f.title} tại {f.rel}:{f.line}")
            pid = patching.from_template(self.conn, self.scan_id, engine, found, f, fid)
            made += bool(pid)
            if pid:
                self.ev.emit("patch.ready", patch_id=pid, finding_id=fid)
            elif self.scan["mode"] == "deep" and not self.ev.stop_ai.is_set():
                from ..verify import agent
                made += agent.write_patch(self, engine, found, f, fid)
        self.step(4, "done", f"{made} bản vá đã qua kiểm" if made else f"đã có {len(have)} bản vá" if have else "không có lỗi nào vá được theo khuôn" if todo else "không có gì cần vá")

    # ---- báo tiến độ ----
    def step(self, no: int, status: str, summary: str = "") -> None:
        if status == "running":
            self.began = time.monotonic()
            self.conn.execute("UPDATE scans SET stage=? WHERE id=?", (no, self.scan_id))
        self.ev.stage(no, status, summary, None if status == "running" else round(time.monotonic() - self.began, 1))

    def degrade(self, text: str) -> None:
        if text not in self.degraded:
            self.degraded.append(text)
            self.conn.execute("UPDATE scans SET degraded=? WHERE id=?", (db.dumps(self.degraded), self.scan_id))
            self.ev.log(text, "warn")

    def finish(self, status: str, reason: str | None) -> None:
        now = store.close_score(self.conn, self.scan_id) if status != "failed" else {}
        self.conn.execute("UPDATE scans SET status=?, error=?, progress=100, finished_at=? WHERE id=?", (status, reason, db.now(), self.scan_id))
        if status != "failed":
            self.ev.progress(100, force=True)
        self.ev.emit("done", status=status, error=reason, score=now.get("score"), grade=now.get("grade"))

    # ================= việc lẻ =================
    def reopen(self):
        """Phân tích lại mã đang có trên đĩa. Nhanh nhờ IR đã nhớ."""
        if not os.path.isdir(paths.io_path(self.root)):
            raise Stop(f"Không còn thấy thư mục {self.root}.")
        p = load(self.root)
        engine = analyze(p)
        found = judge(engine)
        self.semgrep_ok = True
        if self.conn.execute("SELECT 1 FROM findings WHERE scan_id=? AND detectors='[\"semgrep\"]' LIMIT 1", (self.scan_id,)).fetchone():
            found = self.semgrep(p, found)      # có phát hiện chỉ Semgrep thấy thì phải hỏi lại chính nó
        return p, engine, found

    def target(self, found: list, finding_id: str):
        r = self.conn.execute("SELECT f.*, fi.path FROM findings f JOIN files fi ON fi.id=f.file_id WHERE f.id=?", (finding_id,)).fetchone()
        near = [f for f in found if (f.rule, f.rel) == (r["rule_id"], r["path"]) and f.verdict != "safe"]
        hit = next((f for f in near if f.fingerprint == r["fingerprint"]), None) or next((f for f in near if f.line == r["start_line"]), None)
        if hit is None:
            raise patching.PatchError("FILE_CHANGED", "Mã đã thay đổi nên không còn thấy lỗi này ở chỗ cũ. Hãy quét lại.")
        return hit

    def resume_ai(self) -> None:
        self.conn.execute("UPDATE scans SET status='running', error=NULL WHERE id=?", (self.scan_id,))
        self.step(3, "running")
        p, engine, found = self.reopen()
        rows = self.conn.execute("SELECT id, fingerprint, ai_status FROM findings WHERE scan_id=? AND state='open'", (self.scan_id,)).fetchall()
        by_print = {f.fingerprint: f for f in found}
        every = {r["id"]: by_print[r["fingerprint"]] for r in rows if r["fingerprint"] in by_print}
        left = {r["id"] for r in rows if r["ai_status"] in ("none", "error")}
        waiting = self.review(engine, {k: v for k, v in every.items() if k in left and v.verdict != "safe"})
        self.patches(engine, found, every)
        self.finish("partial" if waiting else "done", waiting or None)

    def verify_one(self, finding_id: str) -> None:
        from ..verify import agent
        _, engine, found = self.reopen()
        self.ev.stage_no = 3
        _, reason = agent.review(self, engine, [(finding_id, self.target(found, finding_id))], fresh=True)
        if reason:
            self.ev.emit("error", finding_id=finding_id, message=reason)
        self.ev.emit("finding.upsert", id=finding_id)

    def make_patch(self, finding_id: str, origin: str) -> None:
        _, engine, found = self.reopen()
        f = self.target(found, finding_id)
        if origin == "ai":
            from ..verify import agent
            if not agent.write_patch(self, engine, found, f, finding_id, loud=True):
                self.ev.emit("finding.upsert", id=finding_id)
            return
        pid = patching.from_template(self.conn, self.scan_id, engine, found, f, finding_id)
        if pid is None:
            raise patching.PatchError("NO_TEMPLATE", "Chưa có khuôn vá chắc chắn đúng cho đoạn mã này. Bạn có thể nhờ AI viết hoặc sửa tay theo hướng dẫn.")
        self.ev.emit("patch.ready", patch_id=pid, finding_id=finding_id)

    def _patch(self, patch_id: str):
        return self.conn.execute("SELECT p.*, f.scan_id FROM patches p JOIN findings f ON f.id=p.finding_id WHERE p.id=?", (patch_id,)).fetchone()

    def apply_patch(self, patch_id: str, finding_id: str, run_tests: bool) -> None:
        before = store.current_score(self.conn, self.scan_id)
        self.ev.log("Đang sao lưu và áp dụng bản vá")
        done = patching.apply(self.conn, self._patch(patch_id), load(self.root), run_tests, self.ev.log)
        recheck = self.recheck(patch_id, done["files"], before)
        recheck["resolved"] = self.conn.execute("SELECT state FROM findings WHERE id=?", (finding_id,)).fetchone()[0] == "fixed"
        self.conn.execute("UPDATE patches SET recheck=? WHERE id=?", (db.dumps(recheck), patch_id))
        self.ev.emit("patch.applied", patch_id=patch_id, finding_id=finding_id, tests=done["tests"], recheck=recheck)

    def rollback(self, patch_id: str, finding_id: str, force: bool) -> None:
        before = store.current_score(self.conn, self.scan_id)
        done = patching.rollback(self.conn, self._patch(patch_id), load(self.root), force)
        recheck = self.recheck(patch_id, done["files"], before)
        self.conn.execute("UPDATE patches SET recheck=NULL WHERE id=?", (patch_id,))
        self.ev.emit("patch.rolled_back", patch_id=patch_id, finding_id=finding_id, recheck=recheck)

    def recheck(self, patch_id: str, files: list[str], before: dict) -> dict:
        """Phân tích lại toàn dự án sau khi file đổi, cập nhật danh sách, điểm và các bản vá khác."""
        # shortcut: phân tích lại cả dự án (khoảng 1 giây mỗi 8.000 dòng), chỉ chạy lại hàm liên quan khi dự án quá 500.000 dòng
        self.ev.log("Đang phân tích lại để kiểm tra kết quả")
        _, engine, found = self.reopen()
        with db.tx(self.conn):
            res = store.sync(self.conn, self.scan_id, self.project["id"], engine, found, self.semgrep_ok)
        patching.refresh(self.conn, self.scan_id, engine, found, files)
        after = store.current_score(self.conn, self.scan_id)
        return {"new": res["new"], "files": files, "score_before": before["score"], "score_after": after["score"],
                "grade_before": before["grade"], "grade_after": after["grade"]}

