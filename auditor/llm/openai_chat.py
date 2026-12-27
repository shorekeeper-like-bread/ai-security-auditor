"""Bộ nối cho máy chủ kiểu OpenAI /v1/chat/completions: LM Studio, llama-server, vLLM, Gemini."""
import json
import time

from .base import Config, Http, LLMError, Reply, ToolCall, parse_args


class OpenAIChat:
    tools_with_schema = False

    def __init__(self, c: Config):
        self.c, self.http = c, Http(c, 300)
        self.schema_ok = True

    def models(self) -> list[str]:
        ids = [m["id"].removeprefix("models/") for m in self.http("GET", "/models").get("data", [])]
        return sorted(x for x in ids if "embed" not in x)

    def chat(self, system: str, messages: list[dict], schema=None, tools=None, max_tokens: int = 1200) -> Reply:
        body = {"model": self.c.model, "messages": [{"role": "system", "content": system}, *(self._message(m) for m in messages)]}
        if self.c.provider == "gemini":     # phần suy nghĩ của Gemini cũng tính vào trần này
            body["max_tokens"] = max_tokens + 4000
        else:
            body |= {"max_tokens": max_tokens, "temperature": 0}
        if tools:
            body["tools"] = [{"type": "function", "function": t} for t in tools]
        elif schema and self.schema_ok:
            body["response_format"] = {"type": "json_schema", "json_schema": {"name": "answer", "strict": True, "schema": schema}}
        elif schema:
            body["messages"][0]["content"] += "\n\nReply with one JSON object only, matching this JSON Schema:\n" + json.dumps(schema)
        start = time.monotonic()
        try:
            d = self.http("POST", "/chat/completions", body)
        except LLMError as e:
            if e.kind == "bad" and schema and not tools and self.schema_ok:     # máy chủ không hiểu json_schema: yêu cầu bằng lời
                self.schema_ok = False
                return self.chat(system, messages, schema, tools, max_tokens)
            raise
        choice = (d.get("choices") or [{}])[0]
        msg = choice.get("message") or {}
        if choice.get("finish_reason") == "length":
            raise LLMError("bad", "Model viết quá dài nên câu trả lời bị cắt.")
        if msg.get("refusal") or choice.get("finish_reason") == "content_filter":
            raise LLMError("refused", "Nhà cung cấp từ chối phân tích đoạn mã này.")
        calls = [ToolCall(x.get("id") or str(i), x["function"]["name"], parse_args(x["function"].get("arguments")))
                 for i, x in enumerate(msg.get("tool_calls") or [])]
        use = d.get("usage") or {}
        return Reply(msg.get("content") or "", calls, use.get("prompt_tokens") or 0, use.get("completion_tokens") or 0, msg, time.monotonic() - start)

    @staticmethod
    def _message(m: dict) -> dict:
        if m["role"] == "assistant":
            return m["raw"]
        if m["role"] == "tool":
            return {"role": "tool", "content": m["content"], "tool_call_id": m["id"]}
        return {"role": "user", "content": m["content"]}

    def context(self) -> int | None:
        """LM Studio và vLLM báo ngữ cảnh trong danh sách model, llama-server báo ở /props. Không có thì trả None."""
        if self.c.provider != "compat":
            return None
        for m in self.http("GET", "/models").get("data", []):
            if m.get("id") == self.c.model:
                meta = m.get("meta") or {}
                got = m.get("max_model_len") or m.get("loaded_context_length") or meta.get("n_ctx")
                if got:
                    return int(got)
        root = Config(**{**self.c.__dict__, "base_url": self.c.base_url.rstrip("/").removesuffix("/v1")})
        try:
            return Http(root, 5)("GET", "/props").get("default_generation_settings", {}).get("n_ctx")
        except LLMError:
            return None
