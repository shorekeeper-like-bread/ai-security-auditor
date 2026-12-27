"""Bộ nối Ollama, dùng API gốc /api/chat."""
import time

from .base import Config, Http, LLMError, Reply, ToolCall, parse_args


def _bounded(schema):
    """Thêm trần độ dài vào khuôn, vì model nhỏ đôi khi lặp mãi một mục. Các hãng khác không nhận từ khóa này."""
    if isinstance(schema, list):
        return [_bounded(x) for x in schema]
    if not isinstance(schema, dict):
        return schema
    out = {k: _bounded(v) for k, v in schema.items()}
    if schema.get("type") == "array":
        out["maxItems"] = 10
    elif schema.get("type") == "string":
        out["maxLength"] = 2500
    return out


class Ollama:
    tools_with_schema = False       # ép khuôn JSON thì model không gọi được tool

    def __init__(self, c: Config):
        self.c, self.http = c, Http(c, 300)
        self.shared = ""            # cảnh báo khi chương trình khác nạp model với ngữ cảnh nhỏ hơn

    def models(self) -> list[str]:
        return sorted(m["name"] for m in self.http("GET", "/api/tags").get("models", []) if "embed" not in m["name"] and "bge" not in m["name"])

    def chat(self, system: str, messages: list[dict], schema=None, tools=None, max_tokens: int = 1200) -> Reply:
        body = {"model": self.c.model, "stream": False, "think": False, "keep_alive": "10m",
                "messages": [{"role": "system", "content": system}, *(self._message(m) for m in messages)],
                "options": {"num_ctx": self.c.num_ctx, "num_predict": max_tokens, "temperature": 0, "presence_penalty": 0, "seed": 7}}
        if schema and not tools:
            body["format"] = _bounded(schema)
        if tools:
            body["tools"] = [{"type": "function", "function": t} for t in tools]
        start = time.monotonic()
        d = self.http("POST", "/api/chat", body)
        msg = d.get("message") or {}
        if d.get("done_reason") == "length":
            raise LLMError("bad", "Model viết quá dài nên câu trả lời bị cắt.")
        calls = [ToolCall(str(i), x["function"]["name"], parse_args(x["function"].get("arguments"))) for i, x in enumerate(msg.get("tool_calls") or [])]
        return Reply(msg.get("content") or "", calls, d.get("prompt_eval_count") or 0, d.get("eval_count") or 0, msg, time.monotonic() - start)

    @staticmethod
    def _message(m: dict) -> dict:
        if m["role"] == "assistant":
            return m["raw"]
        if m["role"] == "tool":
            return {"role": "tool", "content": m["content"], "tool_name": m["name"]}
        return {"role": "user", "content": m["content"]}

    def context(self) -> int | None:
        """Ngữ cảnh thật của model đang nạp."""
        for m in self.http("GET", "/api/ps").get("models", []):
            if m.get("name") == self.c.model or m.get("model") == self.c.model:
                return m.get("context_length")
        return None
