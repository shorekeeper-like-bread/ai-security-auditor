"""Phần AI với một máy chủ Ollama giả: đứt giữa chừng, trích dẫn bịa, đồng ý gửi mã, che khóa."""
import json
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from auditor.llm import probe


class Fake:
    """Trả lời theo kịch bản. mode: good, lie (bịa trích dẫn), die (hỏng sau n câu)."""

    def __init__(self):
        self.mode, self.left, self.seen = "good", 0, []
        self.model = "gia-" + secrets.token_hex(3)      # tên riêng cho mỗi bài để không dùng lại câu trả lời đã nhớ
        fake = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def send(self, code, data):
                raw = json.dumps(data).encode()
                self.send_response(code)
                self.send_header("content-length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                if self.path == "/api/ps":
                    return self.send(200, {"models": [{"name": fake.model, "context_length": 8192}]})
                self.send(200, {"models": [{"name": fake.model}, {"name": fake.model + "-cloud"}]})

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["content-length"])))
                fake.seen.append(body)
                if fake.mode == "die":
                    fake.left -= 1
                    if fake.left < 0:
                        return self.send(503, {"error": "dang tat"})
                self.send(200, {"message": {"role": "assistant", "content": json.dumps(fake.answer(body))}, "done_reason": "stop",
                                "prompt_eval_count": 900, "eval_count": 120})
        self.web = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.web.server_port}"
        threading.Thread(target=self.web.serve_forever, daemon=True).start()

    def answer(self, body) -> dict:
        """Người trả lời hoàn hảo: đọc đáp án từ chính gói ngữ cảnh nhờ bộ phân tích."""
        text = body["messages"][1]["content"]
        if "flagged sink" not in text:      # câu hỏi ngắn của bước kiểm tra kết nối
            return {"file": "app.py", "line": 12}
        sink = text.split("flagged sink: ")[1].split("\n")[0]
        file, line = sink.rsplit(":", 1)
        code = {}
        name = ""
        for x in text.split("\n"):
            if x.startswith("<code file="):
                name = x.split('"')[1]
            elif ": " in x and x.split(":")[0].isdigit():
                code[name, int(x.split(":")[0])] = x.split(": ", 1)[1]
        end = {"role": "sink", "file": file, "line": int(line), "code": code[file, int(line)]}
        src = next(((f, n) for (f, n), c in code.items() if "request." in c or "req." in c), (file, int(line)))
        start = {"role": "source", "file": src[0], "line": src[1], "code": code[src]}
        guard = None
        for (f, n), c in code.items():
            for mark, kind in (("SORTS.get(", "allow_list"), ("= int(", "numeric_cast"), (".startswith(BASE + os.sep)", "path_containment")):
                if mark in c:
                    guard = {"kind": kind, "file": f, "line": n, "code": c}
        if self.mode == "lie":
            end = {**end, "code": "khong_co_that(x)"}
        return {"path": [start, end], "value_at_sink": "any text", "source_untrusted": "yes", "reaches_sink": "yes", "protection": guard,
                "unknown_calls": ["prepare_term"] if "prepare_term" in text else [], "reason_vi": "Dữ liệu đi thẳng tới câu lệnh."}


@pytest.fixture
def fake(srv):
    f = Fake()
    srv("PUT", "/settings/ai", json={"provider": "ollama", "base_url": f.url, "model": f.model})
    yield f
    f.web.shutdown()


def steps(srv) -> list[dict]:
    return [json.loads(x) for x in srv.http.post("/api/settings/ai/test").text.splitlines()]


def project(srv) -> dict:
    return srv("POST", "/projects", json={"source": "sample"})


def test_probe_and_full_scan(srv, fake):
    out = steps(srv)
    assert out[-1]["done"] and out[-1]["level"] in ("ok", "warn")
    p = srv("GET", "/settings/ai")["probe"]
    assert p["score"] == p["total"] == len(probe.cases()) and p["trusted"]
    s = srv.scan(project(srv)["id"], "standard")
    assert s["status"] == "done" and s["score"] == 10 and s["tokens_in"] > 0
    f = srv("GET", f"/scans/{s['id']}/findings?verdict=confirmed")["items"]
    assert {x["ai_status"] for x in f} == {"ok"} and {x["verdict_source"] for x in f} == {"static+ai"}
    sent = json.dumps(fake.seen, ensure_ascii=False)
    assert "shop-thanhtoan-7Kq2" not in sent                         # khóa đã che trước khi gửi
    log = srv("GET", "/settings/sent")
    assert log and log[0]["place"] == "local" and log[0]["sent_slices"]


def test_invented_citation_is_rejected(srv, fake):
    steps(srv)
    fake.mode = "lie"
    s = srv.scan(project(srv)["id"], "standard")
    f = srv("GET", f"/scans/{s['id']}/findings?verdict=confirmed")["items"]
    assert len(f) == 5 and {x["ai_status"] for x in f} == {"rejected"} and {x["verdict_source"] for x in f} == {"static"}


def test_ai_dies_then_resumes(srv, fake):                            # T12
    steps(srv)
    fake.mode, fake.left = "die", 2
    s = srv.scan(project(srv)["id"], "standard")
    assert s["status"] == "partial" and s["error"] and s["score"] == 10
    done = [x for x in srv("GET", f"/scans/{s['id']}/findings?verdict=confirmed")["items"] if x["ai_status"] == "ok"]
    assert len(done) == 2
    fake.mode, before = "good", len(fake.seen)
    srv.act(s["id"], f"/scans/{s['id']}/resume", "done")
    s = srv("GET", f"/scans/{s['id']}")
    assert s["status"] == "done" and len(fake.seen) - before == 3
    assert all(x["ai_status"] == "ok" for x in srv("GET", f"/scans/{s['id']}/findings?verdict=confirmed")["items"])


def test_nothing_leaves_without_consent(srv, fake):
    srv("PUT", "/settings/ai", json={"provider": "ollama", "base_url": fake.url, "model": fake.model + "-cloud"})     # model chạy trên mây dù địa chỉ là máy này
    p = project(srv)
    s = srv.scan(p["id"], "standard")
    assert s["status"] == "partial" and fake.seen == []
    ask = next(e["data"] for e in srv("GET", f"/scans/{s['id']}/events") if e["type"] == "consent")
    assert ask["host"] == fake.url.removeprefix("http://") and ask["slices"]
    assert srv("POST", "/consents", ok=False, json={"project_id": p["id"], "host": "khac.example"})["error"]["code"] == "HOST_CHANGED"
    srv("POST", "/consents", json={"project_id": p["id"], "host": ask["host"]})
    srv("PATCH", f"/projects/{p['id']}", json={"offline_only": True})                                       # bật lại offline thì đồng ý cũ không còn tác dụng
    srv.act(s["id"], f"/scans/{s['id']}/resume", "done")
    assert fake.seen == []
    srv("PATCH", f"/projects/{p['id']}", json={"offline_only": False})
    srv.act(s["id"], f"/scans/{s['id']}/resume", "done")
    assert fake.seen


def test_server_missing(srv):
    srv("PUT", "/settings/ai", json={"provider": "ollama", "base_url": "http://127.0.0.1:9", "model": "gia"})
    s = srv.scan(project(srv)["id"], "standard")
    assert s["status"] == "partial" and "Không kết nối được" in s["error"] and s["score"] == 10
    out = steps(srv)
    assert out[-1]["level"] == "bad" and out[-2]["fix"] == "ollama serve"
