"""Bộ nối OpenAI, dùng /v1/responses với store: false."""
import json
import time

from .base import Config, Http, LLMError, Reply, ToolCall, parse_args


class OpenAIResponses:
    tools_with_schema = True

    def __init__(self, c: Config):
        self.c, self.http = c, Http(c, 300)

    def models(self) -> list[str]:
        skip = ("embed", "whisper", "tts", "dall", "image", "audio", "realtime", "moderation", "transcribe", "sora")
        return sorted(m["id"] for m in self.http("GET", "/models").get("data", []) if not any(s in m["id"] for s in skip))

    def chat(self, system: str, messages: list[dict], schema=None, tools=None, max_tokens: int = 1200) -> Reply:
        items: list = []
        for m in messages:
            if m["role"] == "assistant":
                items += m["raw"]
            elif m["role"] == "tool":
                items.append({"type": "function_call_output", "call_id": m["id"], "output": m["content"]})
            else:
                items.append({"role": "user", "content": m["content"]})
        body = {"model": self.c.model, "instructions": system, "input": items, "store": False, "max_output_tokens": max_tokens + 6000,
                "include": ["reasoning.encrypted_content"]}
        if schema:
            body["text"] = {"format": {"type": "json_schema", "name": "answer", "strict": True, "schema": schema}}
        if tools:
            body["tools"] = [{"type": "function", "strict": False, **t} for t in tools]
        start = time.monotonic()
        try:
            d = self.http("POST", "/responses", body)
        except LLMError as e:
            if e.kind != "bad" or "include" not in body:
                raise
            body.pop("include")             # model không suy luận thì không nhận tùy chọn này
            d = self.http("POST", "/responses", body)
        if d.get("status") == "incomplete":
            raise LLMError("bad", "OpenAI dừng trước khi trả lời xong.")
        out, text, calls = d.get("output") or [], "", []
        for item in out:
            if item.get("type") == "function_call":
                calls.append(ToolCall(item["call_id"], item["name"], parse_args(item.get("arguments"))))
            for part in item.get("content") or [] if item.get("type") == "message" else ():
                if part.get("type") == "refusal":
                    raise LLMError("refused", "OpenAI từ chối phân tích đoạn mã này.")
                text += part.get("text", "")
        use = d.get("usage") or {}
        return Reply(text, calls, use.get("input_tokens") or 0, use.get("output_tokens") or 0, json.loads(json.dumps(out)), time.monotonic() - start)

    def context(self) -> int | None:
        return None
