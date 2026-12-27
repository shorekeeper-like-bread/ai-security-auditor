"""Bấm "Chạy tiếp" ngay khi lần quét vừa báo dừng dở, lúc tiến trình cũ còn chưa thoát hẳn."""
import pytest


def test_resume_while_old_process_is_exiting(monkeypatch):
    from auditor import db
    from auditor.api import scans
    from auditor.models import ApiError
    from auditor.worker.manager import Job, Manager

    manager = Manager()                                     # không gọi start(): chỉ xem việc có vào hàng không
    manager.jobs.append(Job("scan", "s_1"))                 # tiến trình cũ còn đang đóng
    monkeypatch.setattr(scans, "manager", manager)
    db.init()
    with db.open_db() as conn:
        conn.execute("INSERT INTO projects(id,name,source_type,source_ref,root_path,created_at) VALUES('p','p','folder','x','x',?)", (db.now(),))
        for sid, mode, status in (("s_1", "standard", "partial"), ("s_2", "quick", "partial"), ("s_3", "standard", "done")):
            conn.execute("INSERT INTO scans(id,project_id,mode,status,engine_version,created_at) VALUES(?,'p',?,?,'2',?)", (sid, mode, status, db.now()))
    assert scans.resume("s_1") == {"ok": True}
    assert [j.kind for j in manager.jobs] == ["scan", "resume_ai"] and manager.lanes["scan"].qsize() == 1
    for sid in ("s_1", "s_2", "s_3"):                       # bấm đúp, quét nhanh, đã xong
        with pytest.raises(ApiError):
            scans.resume(sid)
    assert manager.lanes["scan"].qsize() == 1
