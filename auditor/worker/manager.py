"""Chạy worker trong tiến trình riêng, đánh số và lưu sự kiện, hủy được cả cây tiến trình."""
import json
import queue
import subprocess
import sys
import threading
from dataclasses import dataclass, field

from .. import db, paths, procs
from .hub import hub

FINAL = ("done", "partial", "cancelled", "failed")


@dataclass
class Job:
    kind: str
    scan_id: str
    args: dict = field(default_factory=dict)
    proc: subprocess.Popen | None = None
    group: object = None
    cancelled: bool = False


class Manager:
    """Hai hàng: một cho lần quét, một cho việc lẻ (vá, hoàn tác, hỏi lại AI). Mỗi hàng một việc mỗi lúc."""

    def __init__(self):
        self.lanes = {"scan": queue.Queue(), "task": queue.Queue()}
        self.jobs: list[Job] = []
        self.lock = threading.Lock()
        self.seq_lock = threading.Lock()
        self.closing = False

    def start(self) -> None:
        with db.open_db() as conn:
            stuck = [r[0] for r in conn.execute("SELECT id FROM scans WHERE status IN ('running','queued')")]
            conn.execute("UPDATE scans SET status='failed', error='Bị ngắt khi ứng dụng tắt', finished_at=? "
                         "WHERE status IN ('running','queued')", (db.now(),))
        for scan_id in stuck:
            self.emit(scan_id, "done", {"status": "failed", "error": "Bị ngắt khi ứng dụng tắt"})
        for lane in self.lanes:
            threading.Thread(target=self._lane, args=(lane,), name=f"lane-{lane}", daemon=True).start()

    def submit(self, kind: str, scan_id: str, **args) -> None:
        job = Job(kind, scan_id, args)
        with self.lock:
            self.jobs.append(job)
        self.lanes["scan" if kind in ("scan", "resume_ai") else "task"].put(job)

    def cancel(self, scan_id: str, scope: str = "all") -> bool:
        with self.lock:
            jobs = [j for j in self.jobs if j.scan_id == scan_id and j.kind in ("scan", "resume_ai")]
        for job in jobs:
            if scope == "ai" and job.proc:
                try:
                    job.proc.stdin.write(b"stop_ai\n")
                    job.proc.stdin.flush()
                except OSError:
                    pass
                continue
            job.cancelled = True
            if job.group:
                job.group.kill()
        return bool(jobs)

    def shutdown(self) -> None:
        self.closing = True
        with self.lock:
            jobs = list(self.jobs)
        for job in jobs:
            if job.group:
                job.group.kill()

    def emit(self, scan_id: str, type_: str, data: dict) -> None:
        with self.seq_lock, db.open_db() as conn:
            row = conn.execute("SELECT COALESCE(MAX(seq),0)+1 FROM scan_events WHERE scan_id=?", (scan_id,))
            msg = {"v": 1, "seq": row.fetchone()[0], "ts": db.now(), "type": type_, "data": data}
            try:
                conn.execute("INSERT INTO scan_events(scan_id,seq,ts,type,data) VALUES(?,?,?,?,?)",
                             (scan_id, msg["seq"], msg["ts"], type_, db.dumps(data)))
            except db.sqlite3.IntegrityError:
                return  # lần quét vừa bị xóa
        hub.publish(scan_id, msg)

    def _lane(self, lane: str) -> None:
        while True:
            job = self.lanes[lane].get()
            try:
                if not self.closing and not job.cancelled:
                    self._run(job)
                elif job.cancelled:
                    self._finish(job, "cancelled", None)
            except Exception as e:  # một việc hỏng không được làm chết cả hàng
                self._finish(job, "failed", f"{type(e).__name__}: {e}")
            finally:
                with self.lock:
                    self.jobs.remove(job)

    def _run(self, job: Job) -> None:
        log_path = paths.sub("logs") / f"{job.scan_id}.log"
        cmd = [sys.executable, "-X", "utf8", "-m", "auditor.worker.main",
               json.dumps({"kind": job.kind, "scan_id": job.scan_id, **job.args})]
        ended = False
        with open(log_path, "ab") as log:
            job.proc, job.group = procs.spawn(cmd, cwd=paths.ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                              stderr=log)
            if job.cancelled:
                job.group.kill()
            for line in job.proc.stdout:
                try:
                    ev = json.loads(line)
                    type_, data = ev["type"], ev["data"]
                except (ValueError, KeyError, TypeError):
                    log.write(line)
                    continue
                ended = ended or type_ == "done"
                self.emit(job.scan_id, type_, data)
            code = job.proc.wait()
            job.group.close()
        if job.cancelled and not ended:
            self._finish(job, "cancelled", None)
        elif code and not ended:
            self._finish(job, "failed", f"Tiến trình quét dừng đột ngột (mã {code}). Chi tiết: {log_path}")

    def _finish(self, job: Job, status: str, error: str | None) -> None:
        if self.closing:
            return  # lần mở sau sẽ đánh dấu "bị ngắt"
        if job.kind in ("scan", "resume_ai"):
            with db.open_db() as conn:
                conn.execute("UPDATE scans SET status=?, error=?, finished_at=? WHERE id=?",
                             (status, error, db.now(), job.scan_id))
            self.emit(job.scan_id, "done", {"status": status, "error": error})
        else:
            self.emit(job.scan_id, "patch.failed" if "patch" in job.kind or job.kind == "rollback" else "error",
                      {**job.args, "message": error or "Đã hủy"})


manager = Manager()
