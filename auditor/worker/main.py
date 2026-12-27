"""Điểm vào của tiến trình làm việc: python -m auditor.worker.main '{"kind": ..., "scan_id": ...}'"""
import errno
import json
import sqlite3
import sys
import traceback

from .events import Events


def main() -> int:
    job = json.loads(sys.argv[1])
    ev = Events()
    ev.listen()
    from .. import db
    from ..fix.apply import PatchError
    from . import pipeline
    kind, scan_id = job.pop("kind"), job.pop("scan_id")
    with db.open_db() as conn:
        run = pipeline.Run(conn, ev, scan_id)
        try:
            getattr(run, "full_scan" if kind == "scan" else kind)(**job)
            return 0
        except PatchError as e:
            ev.emit("patch.failed", **job, code=e.code, message=str(e), **e.extra)
            return 0
        except pipeline.Stop as e:
            message = str(e)
        except (sqlite3.OperationalError, OSError) as e:
            traceback.print_exc()
            full = getattr(e, "errno", None) == errno.ENOSPC or "full" in str(e)
            message = "Ổ đĩa đã đầy. Hãy giải phóng thêm khoảng 500 MB rồi thử lại." if full else f"{type(e).__name__}: {e}"
        except Exception as e:
            traceback.print_exc()
            message = f"{type(e).__name__}: {e}"
        if kind in ("scan", "resume_ai"):
            run.finish("failed", message)
        else:
            ev.emit("error" if kind == "verify_one" else "patch.failed", **job, code="FAILED", message=message)
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
