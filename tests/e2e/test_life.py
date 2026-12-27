"""Vòng đời thật: quét, vá, chạy test, hoàn tác, hủy, tắt cứng, dữ liệu không mất."""
import hashlib
import json
import os
import random
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

from auditor import paths
from tests.e2e.client import Server

ORDER = ["sqli", "secret", "path", "idor", "xss"]


def shas(root) -> dict[str, str]:
    return {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest() for p in Path(root).rglob("*") if p.is_file()}


def patches(srv, scan_id: str) -> dict[str, dict]:
    items = srv("GET", f"/scans/{scan_id}/findings?verdict=confirmed")["items"]
    return {f["rule_id"]: srv("GET", "/findings/" + f["id"])["patches"][0] for f in items}


def test_sample_without_ai(srv):                                    # T2
    p = srv("POST", "/projects", json={"source": "sample"})
    start = time.time()
    s = srv.scan(p["id"])
    assert time.time() - start < 10
    assert s["status"] == "done" and s["score"] == 10 and s["grade"] == "F"
    assert srv("GET", f"/scans/{s['id']}/findings")["totals"] == {"confirmed": 5, "false_positive": 3}


def test_apply_all_with_tests(srv):                                 # T3
    p = srv("POST", "/projects", json={"source": "sample"})
    s = srv.scan(p["id"])
    todo, scores = patches(srv, s["id"]), []
    for rule in ORDER:
        e = srv.act(s["id"], f"/patches/{todo[rule]['id']}/apply", "patch.applied", "patch.failed", body={"run_tests": True})
        assert e["type"] == "patch.applied", e
        assert e["data"]["tests"] == {"passed": 6, "failed": 0, "broken": [], "ran": True}
        assert e["data"]["recheck"]["resolved"] and e["data"]["recheck"]["new"] == 0
        scores.append(e["data"]["recheck"]["score_after"])
    assert scores == [50, 65, 80, 95, 100]
    # test sinh kèm phải xanh trên mã đã vá và đỏ trên mã gốc
    root = Path(p["root_path"])
    tests = [x["test_code"] for x in todo.values() if x["test_framework"] == "pytest" and x["test_code"]]
    assert len(tests) >= 2
    (root / "tests" / "test_va.py").write_text("\n\n".join(tests), encoding="utf-8")
    cmd = [sys.executable, "-X", "utf8", "-m", "pytest", "-q", "-p", "no:cacheprovider", "tests/test_va.py"]
    run = subprocess.run(cmd, cwd=root, capture_output=True, text=True, encoding="utf-8")
    assert run.returncode == 0, run.stdout[-3000:]
    for f in paths.SAMPLE.glob("*.py"):
        shutil.copy(f, root / f.name)
    run = subprocess.run(cmd, cwd=root, capture_output=True, text=True, encoding="utf-8")
    assert f"{len(tests)} failed" in run.stdout, run.stdout[-3000:]


def variant(root: Path, kind: str) -> None:
    """Đổi bảng mã và kiểu xuống dòng của mọi file mã trong bản sao."""
    for p in [*root.glob("*.py"), root / "web/server.js"]:
        text = p.read_text(encoding="utf-8")
        if kind == "crlf":
            data = text.replace("\n", "\r\n").encode()
        elif kind == "bom":
            data = b"\xef\xbb\xbf" + text.encode()
        elif kind == "cp1258":
            mark = "//" if p.suffix == ".js" else "#"
            body = text.encode("ascii", "ignore").decode()
            data = f"{mark} -*- coding: cp1258 -*-\n{mark} ".encode() + "Ghi chú của người bán hàng: đơn đã được trả tiền".encode("cp1258", "ignore") + b"\n" + body.encode()
        elif kind == "mixed":
            lines = text.split("\n")
            data = "".join(x + ("\r\n" if i % 3 else "\n") for i, x in enumerate(lines[:-1])).encode() + lines[-1].encode()
        elif kind == "noeol":
            data = text.rstrip("\n").encode()
        else:
            data = text.encode()
        p.write_bytes(data)


@pytest.mark.parametrize("kind", ["lf", "crlf", "bom", "cp1258", "mixed", "noeol"])
def test_rollback_any_order(srv, tmp_path, kind):                   # T4
    root = tmp_path / "Dự án (thử) & 1"
    shutil.copytree(paths.SAMPLE, root, ignore=shutil.ignore_patterns("__pycache__", ".pytest_cache", "tests"))
    variant(root, kind)
    before = shas(root)
    p = srv("POST", "/projects", json={"source": "folder", "path": str(root)})
    s = srv.scan(p["id"])
    todo = patches(srv, s["id"])
    assert sorted(todo) == sorted(ORDER) and all(x["status"] == "verified" for x in todo.values()), {k: v["gate"] for k, v in todo.items()}
    rng = random.Random(kind)
    for _ in range(2):
        on = [x["id"] for x in todo.values()]
        rng.shuffle(on)
        for pid in on:
            e = srv.act(s["id"], f"/patches/{pid}/apply", "patch.applied", "patch.failed")
            assert e["type"] == "patch.applied", e
        assert srv("GET", f"/scans/{s['id']}")["now"]["score"] == 100
        rng.shuffle(on)
        for pid in on:
            e = srv.act(s["id"], f"/patches/{pid}/rollback", "patch.rolled_back", "patch.failed")
            assert e["type"] == "patch.rolled_back", e
        assert shas(root) == before
        now = srv("GET", f"/scans/{s['id']}")["now"]
        assert now["score"] == 10 and now["fixed"] == 0


def test_rollback_keeps_later_edits(srv, tmp_path):
    root = tmp_path / "x"
    shutil.copytree(paths.SAMPLE, root, ignore=shutil.ignore_patterns("__pycache__", ".pytest_cache", "tests"))
    p = srv("POST", "/projects", json={"source": "folder", "path": str(root)})
    s = srv.scan(p["id"])
    pid = patches(srv, s["id"])["sqli"]["id"]
    srv.act(s["id"], f"/patches/{pid}/apply", "patch.applied")
    f, original = root / "users.py", (paths.SAMPLE / "users.py").read_bytes()
    f.write_bytes(f.read_bytes() + b"\n# them sau khi va\n")
    assert srv.act(s["id"], f"/patches/{pid}/rollback", "patch.rolled_back", "patch.failed")["type"] == "patch.rolled_back"
    assert f.read_bytes() == original + b"\n# them sau khi va\n"
    # sửa đúng đoạn đã vá: phải hỏi trước, ép buộc thì trả cả file từ bản sao lưu
    f.write_bytes(original)
    s = srv.scan(p["id"])
    pid = patches(srv, s["id"])["sqli"]["id"]
    srv.act(s["id"], f"/patches/{pid}/apply", "patch.applied")
    f.write_bytes(f.read_bytes().replace(b"LIKE ? ORDER BY id", b"LIKE ? ORDER BY name"))
    changed = f.read_bytes()
    e = srv.act(s["id"], f"/patches/{pid}/rollback", "patch.rolled_back", "patch.failed")
    assert e["data"]["code"] == "ROLLBACK_CONFLICT" and f.read_bytes() == changed
    srv.act(s["id"], f"/patches/{pid}/rollback", "patch.rolled_back", body={"force": True})
    assert f.read_bytes() == original


def test_changed_file_is_not_overwritten(srv, tmp_path):
    root = tmp_path / "x"
    shutil.copytree(paths.SAMPLE, root, ignore=shutil.ignore_patterns("__pycache__", ".pytest_cache", "tests"))
    p = srv("POST", "/projects", json={"source": "folder", "path": str(root)})
    s = srv.scan(p["id"])
    pid = patches(srv, s["id"])["sqli"]["id"]
    f = root / "users.py"
    f.write_bytes(f.read_bytes() + b"# sua\n")
    data = f.read_bytes()
    e = srv.act(s["id"], f"/patches/{pid}/apply", "patch.applied", "patch.failed")
    assert e["data"]["code"] == "FILE_CHANGED" and f.read_bytes() == data


def test_triage_survives_rescan(srv, tmp_path):
    root = tmp_path / "x"
    shutil.copytree(paths.SAMPLE, root, ignore=shutil.ignore_patterns("__pycache__", ".pytest_cache", "tests"))
    p = srv("POST", "/projects", json={"source": "folder", "path": str(root)})
    s = srv.scan(p["id"])
    f = next(x for x in srv("GET", f"/scans/{s['id']}/findings")["items"] if x["rule_id"] == "xss")
    r = srv("POST", f"/findings/{f['id']}/triage", ok=False, json={"decision": "false_positive", "note": " "})
    assert r["error"]["code"] == "NOTE_REQUIRED"
    srv("POST", f"/findings/{f['id']}/triage", json={"decision": "false_positive", "note": "Trang chỉ dùng nội bộ"})
    (root / "web/server.js").write_text("// dòng mới\n" + (root / "web/server.js").read_text(encoding="utf-8"), encoding="utf-8")
    s2 = srv.scan(p["id"])
    again = next(x for x in srv("GET", f"/scans/{s2['id']}/findings")["items"] if x["rule_id"] == "xss")
    assert again["verdict"] == "false_positive" and again["verdict_source"] == "human" and s2["score"] == 15
    diff = srv("GET", f"/compare?a={s['id']}&b={s2['id']}")
    assert (len(diff["fixed"]), len(diff["new"]), len(diff["same"])) == (0, 0, 4)


@pytest.fixture(scope="module")
def big(tmp_path_factory):
    """Dự án đủ lớn để việc quét kéo dài vài giây."""
    root = tmp_path_factory.mktemp("lon")
    src = "\n".join((paths.SAMPLE / f).read_text(encoding="utf-8") for f in ("users.py", "orders.py", "files.py"))
    for i in range(900):
        (root / f"m{i}.py").write_text(src + f"\n# {i}\n" + "\n".join(f"def f{i}_{j}(a, b):\n    x = a + b\n    return x if x else f{i}_{max(j - 1, 0)}(a, x)\n" for j in range(40)), encoding="utf-8")
    return root


def alive(home) -> list[str]:
    """Tiến trình quét còn sống có dòng lệnh thuộc máy chủ của bài kiểm này."""
    out = subprocess.run(["powershell", "-NoProfile", "-Command",
                          "Get-CimInstance Win32_Process -Filter \"Name='python.exe'\" | ForEach-Object { \"$($_.ProcessId) $($_.ParentProcessId) $($_.CommandLine)\" }"],
                         capture_output=True, text=True, encoding="utf-8", errors="replace").stdout
    return [x for x in out.splitlines() if home in x]


def test_cancel_and_api_speed(srv, big):                            # T6
    p = srv("POST", "/projects", json={"source": "folder", "path": str(big)})
    s = srv("POST", "/scans", json={"project_id": p["id"], "mode": "quick"})
    srv.wait(s["id"], "progress")
    took = []
    for i in range(40):
        t = time.perf_counter()
        srv("GET", ["/projects", f"/scans/{s['id']}", f"/scans/{s['id']}/findings"][i % 3])
        took.append(time.perf_counter() - t)
    assert sorted(took)[37] < 0.2, sorted(took)[-5:]
    assert srv("GET", f"/scans/{s['id']}")["status"] == "running"
    assert alive(s["id"])
    t = time.time()
    srv("POST", f"/scans/{s['id']}/cancel", json={"scope": "all"})
    e = srv.wait(s["id"], "done")
    assert time.time() - t < 2 and e["data"]["status"] == "cancelled"
    assert alive(s["id"]) == []


def test_hard_kill_keeps_data(big, tmp_path):                       # T8
    s1 = Server(tmp_path)
    sample = s1("POST", "/projects", json={"source": "sample"})
    ok = s1.scan(sample["id"])
    p = s1("POST", "/projects", json={"source": "folder", "path": str(big)})
    s = s1("POST", "/scans", json={"project_id": p["id"], "mode": "quick"})
    s1.wait(s["id"], "progress")
    s1.proc.kill()
    s1.proc.wait()
    time.sleep(1)
    assert alive(s["id"]) == []
    s2 = Server(tmp_path)
    try:
        dead = s2("GET", f"/scans/{s['id']}")
        assert dead["status"] == "failed" and "tắt" in dead["error"]
        assert s2("GET", f"/scans/{ok['id']}")["score"] == 10
        assert s2.scan(sample["id"])["score"] == 10
    finally:
        s2.stop()


def test_quick_scan_without_network(tmp_path):                      # T11
    code = ("import socket, sys, json\n"
            "real = socket.socket.connect\n"
            "def guard(self, addr):\n"
            "    if not (isinstance(addr, tuple) and addr[0] in ('127.0.0.1', '::1')):\n"
            "        raise RuntimeError(f'goi ra ngoai: {addr}')\n"
            "    return real(self, addr)\n"
            "socket.socket.connect = guard\n"
            "from auditor import db\n"
            "from auditor.worker import main\n"
            "db.init()\n"
            "with db.open_db() as c:\n"
            "    c.execute(\"INSERT INTO projects(id,name,source_type,source_ref,root_path,created_at) VALUES('p','p','folder','x',?,'')\", (sys.argv[2],))\n"
            "    c.execute(\"INSERT INTO scans(id,project_id,mode,status,engine_version,created_at) VALUES('s','p','quick','queued','1','')\")\n"
            "sys.argv = ['x', sys.argv[1]]\n"
            "main.main()\n")
    out = subprocess.run([sys.executable, "-X", "utf8", "-c", code, json.dumps({"kind": "scan", "scan_id": "s"}), str(paths.SAMPLE)], cwd=paths.ROOT,
                         env={**os.environ, "AISEC_HOME": str(tmp_path)}, capture_output=True, text=True, encoding="utf-8", stdin=subprocess.DEVNULL)
    last = json.loads(out.stdout.strip().splitlines()[-1])
    assert last["type"] == "done" and last["data"]["score"] == 10, out.stderr[-2000:]
