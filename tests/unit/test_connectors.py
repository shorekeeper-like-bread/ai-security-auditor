"""Bộ nối OpenAI, Claude và máy chủ kiểu OpenAI (cả Gemini) với một máy chủ giả nói đúng giao thức từng hãng."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from auditor.llm import base

SCHEMA = {"type": "object", "properties": {"ok": {"type": "boolean"}}, "required": ["ok"], "additionalProperties": False}
TOOL = {"name": "find_definition", "description": "x", "parameters": {"type": "object", "properties": {"symbol": {"type": "string"}}, "required": ["symbol"]}}
KEY = "khoa-gia-de-thu"


def openai(body, mode):
    if mode == "refuse":
        return {"status": "completed", "output": [{"type": "message", "content": [{"type": "refusal", "refusal": "no"}]}]}
    done = any(x.get("type") == "function_call_output" for x in body["input"])
    out = {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": '{"ok": true}'}]} if done else \
        {"type": "function_call", "call_id": "c1", "name": "find_definition", "arguments": '{"symbol": "f"}'}
    return {"status": "completed", "output": [{"type": "reasoning", "id": "r1", "encrypted_content": "zz", "summary": []}, out], "usage": {"input_tokens": 90, "output_tokens": 7}}


def chat(body, mode):
    if mode == "refuse":
        return {"choices": [{"finish_reason": "content_filter", "message": {"role": "assistant", "content": None}}]}
    done = any(m["role"] == "tool" for m in body["messages"])
    msg = {"role": "assistant", "content": '{"ok": true}'} if done else \
        {"role": "assistant", "content": None, "tool_calls": [{"id": "c1", "type": "function", "function": {"name": "find_definition", "arguments": '{"symbol": "f"}'}}]}
    return {"choices": [{"finish_reason": "stop" if done else "tool_calls", "message": msg}], "usage": {"prompt_tokens": 90, "completion_tokens": 7}}


def claude(body, mode):
    done = isinstance(body["messages"][-1]["content"], list)
    if done:
        block, delta = {"type": "text", "text": ""}, {"type": "text_delta", "text": '{"ok": true}'}
    else:
        block, delta = {"type": "tool_use", "id": "c1", "name": "find_definition", "input": {}}, {"type": "input_json_delta", "partial_json": '{"symbol": "f"}'}
    stop = "refusal" if mode == "refuse" else "end_turn" if done else "tool_use"
    return [{"type": "message_start", "message": {"id": "m1", "type": "message", "role": "assistant", "model": body["model"], "content": [], "stop_reason": None, "stop_sequence": None,
                                                  "usage": {"input_tokens": 60, "cache_read_input_tokens": 30, "cache_creation_input_tokens": 0, "output_tokens": 1}}},
            {"type": "content_block_start", "index": 0, "content_block": block}, {"type": "content_block_delta", "index": 0, "delta": delta}, {"type": "content_block_stop", "index": 0},
            {"type": "message_delta", "delta": {"stop_reason": stop, "stop_sequence": None}, "usage": {"output_tokens": 7}}, {"type": "message_stop"}]


@pytest.fixture
def server():
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def send(self, code, raw, kind="application/json"):
            self.send_response(code)
            self.send_header("content-type", kind)
            self.send_header("content-length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["content-length"])))
            web.seen.append(body)
            if KEY not in (self.headers.get("authorization") or "") + (self.headers.get("x-api-key") or ""):
                return self.send(401, json.dumps({"error": {"type": "authentication_error", "message": "bad key"}}).encode())
            if web.mode == "old" and ("response_format" in body or "include" in body):
                return self.send(400, b'{"error": {"message": "unknown option"}}')
            if self.path.startswith("/v1/messages"):
                raw = "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in claude(body, web.mode)).encode()
                return self.send(200, raw, "text/event-stream")
            self.send(200, json.dumps((openai if self.path == "/responses" else chat)(body, web.mode)).encode())
    web = ThreadingHTTPServer(("127.0.0.1", 0), H)
    web.mode, web.seen = "good", []
    threading.Thread(target=web.serve_forever, daemon=True).start()
    yield web
    web.shutdown()
    web.server_close()


def connect(web, provider, key=KEY):
    return base.connect(base.Config(provider, f"http://127.0.0.1:{web.server_port}", "gia", 8192, 6, key))


ALL = pytest.mark.parametrize("provider", ["openai", "claude", "compat", "gemini"])


@ALL
def test_tool_then_answer(server, provider):
    ai, first = connect(server, provider), {"role": "user", "content": "hỏi"}
    r = ai.chat("hệ thống", [first], tools=[TOOL])
    assert [(c.id, c.name, c.args) for c in r.calls] == [("c1", "find_definition", {"symbol": "f"})]
    r = ai.chat("hệ thống", [first, {"role": "assistant", "raw": r.raw}, {"role": "tool", "id": "c1", "name": "find_definition", "content": "def f"}], schema=SCHEMA)
    assert json.loads(r.text) == {"ok": True} and not r.calls and (r.tokens_in, r.tokens_out) == (90, 7)
    last = server.seen[-1]
    if provider == "openai":        # không lưu ở OpenAI, và phần suy luận phải gửi lại nguyên vẹn
        assert last["store"] is False and any(x.get("encrypted_content") == "zz" for x in last["input"])
    if provider == "claude":
        assert "temperature" not in last and "tool_choice" not in last and last["fallbacks"] == "default"
        assert last["messages"][1]["content"][0]["id"] == last["messages"][2]["content"][0]["tool_use_id"] == "c1"


@ALL
def test_wrong_key_and_refusal(server, provider):
    ask = [{"role": "user", "content": "hỏi"}]
    with pytest.raises(base.LLMError) as e:
        connect(server, provider, "sai").chat("x", ask, schema=SCHEMA)
    assert e.value.kind == "auth" and "sai" not in str(e.value)
    server.mode = "refuse"
    with pytest.raises(base.LLMError) as e:
        connect(server, provider).chat("x", ask, schema=SCHEMA)
    assert e.value.kind == "refused"


@pytest.mark.parametrize("provider", ["openai", "compat"])
def test_server_without_new_options(server, provider):
    """Máy chủ cũ không hiểu json_schema hoặc include: tự bỏ tùy chọn đó rồi hỏi lại."""
    server.mode = "old"
    r = connect(server, provider).chat("x", [{"role": "user", "content": "hỏi"}], schema=SCHEMA)
    assert r.calls and len(server.seen) == 2
