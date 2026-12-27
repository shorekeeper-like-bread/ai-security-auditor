"""Bộ nối Claude, dùng SDK chính thức của Anthropic."""
import time

import anthropic

from .base import Config, LLMError, Reply, ToolCall


class Claude:
    tools_with_schema = True

    def __init__(self, c: Config):
        self.c = c
        self.client = anthropic.Anthropic(api_key=c.key, base_url=c.base_url, timeout=300, max_retries=2)

    def _call(self, fn):
        try:
            return fn()
        except (anthropic.AuthenticationError, anthropic.PermissionDeniedError) as e:
            raise LLMError("auth", "Anthropic không chấp nhận khóa API.") from e
        except anthropic.NotFoundError as e:
            raise LLMError("model", f"Tài khoản này không dùng được model {self.c.model}.") from e
        except anthropic.APIConnectionError as e:
            raise LLMError("offline", "Không kết nối được tới api.anthropic.com.") from e
        except anthropic.APIStatusError as e:
            if e.status_code in (429, 529, 503):
                raise LLMError("busy", "Anthropic đang quá tải hoặc tài khoản đã hết hạn mức.") from e
            raise LLMError("bad", f"Anthropic báo lỗi {e.status_code}: {str(e.message)[:200]}") from e

    def models(self) -> list[str]:
        return self._call(lambda: [m.id for m in self.client.models.list(limit=100)])

    def chat(self, system: str, messages: list[dict], schema=None, tools=None, max_tokens: int = 1200) -> Reply:
        out: list = []
        for m in messages:
            if m["role"] == "assistant":
                out.append({"role": "assistant", "content": m["raw"]})
            elif m["role"] == "tool":
                block = {"type": "tool_result", "tool_use_id": m["id"], "content": m["content"]}
                if out and out[-1]["role"] == "user" and isinstance(out[-1]["content"], list):
                    out[-1]["content"].append(block)        # mọi kết quả của một lượt phải nằm chung một tin
                else:
                    out.append({"role": "user", "content": [block]})
            else:
                out.append({"role": "user", "content": m["content"]})
        config: dict = {"effort": "medium"}
        if schema:
            config["format"] = {"type": "json_schema", "schema": schema}
        extra = {"tools": [{"name": t["name"], "description": t["description"], "input_schema": t["parameters"]} for t in tools]} if tools else {}
        start = time.monotonic()
        # phần suy nghĩ tính vào max_tokens nên đặt trần rộng; SDK tự gom luồng thành câu trả lời hoàn chỉnh
        kwargs = {"model": self.c.model, "max_tokens": max_tokens + 14_000, "messages": out, "output_config": config,
                  "system": [{"type": "text", "text": system, "cache_control": {"type": "ephemeral"}}],
                  "betas": ["server-side-fallback-2026-07-01"], "fallbacks": "default", **extra}

        def send():
            with self.client.beta.messages.stream(**kwargs) as s:
                return s.get_final_message()
        r = self._call(send)
        if r.stop_reason == "refusal":
            raise LLMError("refused", "Claude từ chối phân tích đoạn mã này.")
        if r.stop_reason not in ("end_turn", "tool_use"):
            raise LLMError("bad", f"Claude dừng giữa chừng ({r.stop_reason}).")
        text = next((b.text for b in reversed(r.content) if b.type == "text"), "")
        calls = [ToolCall(b.id, b.name, b.input if isinstance(b.input, dict) else None) for b in r.content if b.type == "tool_use"]
        used = r.usage.input_tokens + (r.usage.cache_read_input_tokens or 0) + (r.usage.cache_creation_input_tokens or 0)
        return Reply(text, calls, used, r.usage.output_tokens, r.content, time.monotonic() - start)

    def context(self) -> int | None:
        return None
