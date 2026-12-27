"""Ứng dụng tự bảo vệ: trang web lạ, ZIP độc, đường dẫn thoát ra ngoài, khóa bí mật."""
import asyncio
import io
import json
import stat
import zipfile

import httpx
import pytest
import websockets

from auditor import paths


@pytest.mark.parametrize("head,code", [                             # T10
    ({}, 200), ({"host": "evil.example"}, 403), ({"origin": "http://evil.example"}, 403), ({"origin": "null"}, 403), ({"x-aisec-token": ""}, 403),
    ({"x-aisec-token": "sai"}, 403)])
def test_guard(srv, head, code):
    r = httpx.get(srv.url + "/api/projects", headers={"x-aisec-token": srv.token, **head}, trust_env=False)
    assert r.status_code == code


def test_page_headers(srv):
    r = httpx.get(srv.url + "/", trust_env=False)
    assert "default-src 'none'" in r.headers["content-security-policy"] and "unsafe" not in r.headers["content-security-policy"]
    assert "access-control-allow-origin" not in r.headers


def socket(srv, scan_id: str, after: int = 0, origin=True, token=None):
    return websockets.connect(f"ws://127.0.0.1:{srv.port}/ws/scans/{scan_id}?after={after}", origin=srv.url if origin is True else origin, proxy=None)


def test_socket_replay(srv):                                        # T7
    p = srv("POST", "/projects", json={"source": "sample"})
    s = srv("POST", "/scans", json={"project_id": p["id"], "mode": "quick"})

    async def go():
        got, after = [], 0
        for part in range(4):       # ngắt ba lần, mỗi lần nối lại từ seq cuối
            async with socket(srv, s["id"], after) as ws:
                await ws.send(json.dumps({"token": srv.token}))
                assert json.loads(await ws.recv())["type"] == "snapshot"
                while part == 3 or len(got) < 4 * (part + 1):
                    m = json.loads(await asyncio.wait_for(ws.recv(), 30))
                    if m["type"] == "ping":
                        continue
                    got.append(m)
                    after = m["seq"]
                    if m["type"] == "done":
                        return got
        return got
    got = asyncio.run(go())
    assert [m["seq"] for m in got] == list(range(1, len(got) + 1)) and got[-1]["type"] == "done"
    assert got == srv("GET", f"/scans/{s['id']}/events")


def test_socket_needs_token_and_origin(srv):
    async def refused(origin, first):
        try:
            async with socket(srv, "s_x", origin=origin) as ws:
                await ws.send(first)
                await ws.recv()
        except (websockets.exceptions.InvalidStatus, websockets.exceptions.ConnectionClosed):
            return True
        return False
    assert asyncio.run(refused("http://evil.example", "{}"))
    assert asyncio.run(refused(None, json.dumps({"token": srv.token})))
    assert asyncio.run(refused(True, json.dumps({"token": "sai"})))
    assert asyncio.run(refused(True, "[]"))


def pack(*items, link=None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in items:
            z.writestr(name, data)
        if link:
            info = zipfile.ZipInfo(link)
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            z.writestr(info, "../../x")
    return buf.getvalue()


@pytest.mark.parametrize("name,data", [                             # T9
    ("thoát thư mục", pack(("ok.py", "x=1"), ("../../evil.py", "x"))), ("gạch ngược", pack(("..\\..\\evil.py", "x"))),
    ("ổ đĩa", pack(("C:/evil.py", "x"))), ("tuyệt đối", pack(("/evil.py", "x"))), ("tên CON", pack(("src/con.py", "x"))),
    ("luồng phụ NTFS", pack(("a.py:evil", "x"))), ("liên kết", pack(("ok.py", "x"), link="lien-ket")),
    ("bom nén", pack(("a.py", b"0" * 60_000_000))), ("không phải ZIP", b"khong phai zip")])
def test_bad_zip(srv, name, data):
    ws = paths.Path(srv("GET", "/health")["home"]) / "ws"
    before = set(ws.rglob("*")) if ws.exists() else set()
    r = srv.http.post("/api/projects/upload", files={"file": ("x.zip", data)})
    assert r.status_code == 400 and r.json()["error"]["code"] == "BAD_ZIP", r.text
    assert set(ws.rglob("*")) == before


def test_zip_patch_and_export(srv):
    items = [(f"shop/{f.relative_to(paths.SAMPLE).as_posix()}", f.read_bytes()) for f in paths.SAMPLE.rglob("*")
             if f.is_file() and "__pycache__" not in f.parts and ".pytest_cache" not in f.parts]
    p = srv.http.post("/api/projects/upload", files={"file": ("Cửa hàng.zip", pack(*items))}).json()
    assert p["name"] == "Cửa hàng" and p["files_by_lang"]["Python"] >= 6
    s = srv.scan(p["id"])
    assert s["score"] == 10
    f = srv("GET", f"/scans/{s['id']}/findings")["items"][0]
    pid = srv("GET", "/findings/" + f["id"])["patches"][0]["id"]
    r = srv("POST", f"/patches/{pid}/apply", ok=False, json={"run_tests": True})
    assert r["error"]["code"] == "TESTS_BLOCKED"
    srv.act(s["id"], f"/patches/{pid}/apply", "patch.applied")
    out = zipfile.ZipFile(io.BytesIO(srv("GET", f"/projects/{p['id']}/export.zip").content))
    assert b"LIKE ?" in out.read("shop/users.py")


def test_folders_and_paths(srv, tmp_path):
    for bad in ("C:\\", "C:\\Windows\\System32", "", str(tmp_path / "khong-co")):
        assert "error" in srv("POST", "/projects", ok=False, json={"source": "folder", "path": bad})
    for bad in ("http://github.com/a/b", "https://user:pass@github.com/a/b", "file:///C:/x", "--upload-pack=calc", "ext::sh -c x"):
        assert srv("POST", "/projects", ok=False, json={"source": "git", "url": bad})["error"]["code"] == "BAD_URL"
    p = srv("POST", "/projects", json={"source": "sample"})
    s = srv.scan(p["id"])
    for bad in ("../../../../Windows/win.ini", "C:/Windows/win.ini", "..\\..\\auditor.db"):
        assert srv("GET", f"/scans/{s['id']}/code", ok=False, params={"path": bad})["error"]["code"] == "NO_FILE"


def test_html_in_names_and_secret_never_leaves(srv, tmp_path):
    root = tmp_path / "x"
    root.mkdir()
    secret = "kQ82hsLq0plMz71xRt55"
    (root / "a&lt;b&gt;'.py").write_text(f"API_SECRET = '{secret}'\n", encoding="utf-8")
    p = srv("POST", "/projects", json={"source": "folder", "path": str(root)})
    s = srv.scan(p["id"])
    f = srv("GET", f"/scans/{s['id']}/findings")["items"][0]
    detail = srv("GET", "/findings/" + f["id"])
    assert secret not in json.dumps({k: v for k, v in detail.items() if k != "patches"})
    for fmt in ("html", "md", "json"):
        r = srv.http.get(f"/api/scans/{s['id']}/report?format={fmt}")
        assert secret not in r.text
    assert "a&amp;lt;b&amp;gt;&#39;.py" in srv.http.get(f"/api/scans/{s['id']}/report?format=html").text
    ticket = srv("POST", f"/scans/{s['id']}/print")["url"]
    assert httpx.get(srv.url + ticket, trust_env=False).status_code == 200
    assert httpx.get(srv.url + ticket, trust_env=False).status_code == 404


def test_key_is_write_only(srv):
    key = "sk-thu-nghiem-" + "x9" * 12
    out = srv("PUT", "/settings/ai/key", json={"provider": "openai", "key": key})
    assert key not in json.dumps(out) and out["keys"]["openai"] == "••••x9x9"
    home = paths.Path(srv("GET", "/health")["home"])
    for f in home.glob("auditor.db*"):
        assert key.encode() not in f.read_bytes()
    assert "openai" not in srv("DELETE", "/settings/ai/key?provider=openai")["keys"]
    base = {"provider": "compat", "model": "m"}
    for bad in ("ftp://x", "http://a:b@127.0.0.1", "http://api.example.com/v1", "javascript:alert(1)"):
        assert "error" in srv("PUT", "/settings/ai", ok=False, json={**base, "base_url": bad})
