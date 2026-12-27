"""Phần chung của các bộ nối AI: kiểu dữ liệu, danh sách nhà cung cấp, nơi mã sẽ được gửi tới."""
import ipaddress
import json
import os
from dataclasses import dataclass, field
from urllib.parse import urlsplit

import httpx

from .. import db, security
from ..config import AI_DEFAULTS

PROVIDERS = {
    "ollama": {"label": "Ollama trên máy này", "base_url": "http://127.0.0.1:11434", "key": False, "fixed": False, "retention": ""},
    "compat": {"label": "Máy chủ kiểu OpenAI (LM Studio, llama-server, vLLM)", "base_url": "http://127.0.0.1:1234/v1", "key": True,
               "fixed": False, "retention": "Do người quản lý máy chủ đó quyết định."},
    "claude": {"label": "Claude (Anthropic)", "base_url": "https://api.anthropic.com", "key": True, "fixed": True,
               "retention": "Claude Opus 5.6 yêu cầu lưu dữ liệu 30 ngày."},
    "openai": {"label": "OpenAI", "base_url": "https://api.openai.com/v1", "key": True, "fixed": True,
               "retention": "Ứng dụng gửi với store: false. Thời hạn lưu nhật ký theo điều khoản của OpenAI."},
    "gemini": {"label": "Gemini (Google)", "base_url": "https://generativelanguage.googleapis.com/v1beta/openai", "key": True, "fixed": True,
               "retention": "Theo điều khoản của Google. Gói miễn phí có thể dùng dữ liệu để cải thiện sản phẩm."},
}


class LLMError(Exception):
    """kind: offline, auth, model, refused, busy, bad"""

    def __init__(self, kind: str, message: str):
        super().__init__(message)
        self.kind = kind


@dataclass
class ToolCall:
    id: str
    name: str
    args: dict | None       # None: model trả tham số không phải JSON


@dataclass
class Reply:
    text: str
    calls: list[ToolCall] = field(default_factory=list)
    tokens_in: int = 0
    tokens_out: int = 0
    raw: object = None      # nội dung gốc, phải gửi lại nguyên vẹn ở lượt sau
    seconds: float = 0.0


@dataclass
class Config:
    provider: str
    base_url: str
    model: str
    num_ctx: int
    max_steps: int
    key: str = ""

    @property
    def host(self) -> str:
        u = urlsplit(self.base_url)
        return u.netloc.rsplit("@", 1)[-1]

    @property
    def place(self) -> str:
        """local: trên máy này. lan: máy khác trong mạng. external: ra ngoài internet."""
        name = (urlsplit(self.base_url).hostname or "").lower()
        if self.provider == "ollama" and self.model.lower().endswith("cloud"):
            return "external"
        if name == "localhost" or name.endswith(".localhost"):
            return "local"
        try:
            ip = ipaddress.ip_address(name)
        except ValueError:
            return "external" if "." in name else "lan"
        return "local" if ip.is_loopback else "lan" if ip.is_private or ip.is_link_local else "external"


def key_name(provider: str) -> str:
    return f"AISEC_KEY_{provider.upper()}"


def config(conn) -> Config:
    raw = {**AI_DEFAULTS, **db.get_setting(conn, "ai", {})}
    c = Config(**{k: raw[k] for k in ("provider", "base_url", "model", "num_ctx", "max_steps")})
    if PROVIDERS[c.provider]["key"]:
        row = conn.execute("SELECT blob FROM secrets WHERE name=?", (f"llm:{c.provider}",)).fetchone()
        try:
            c.key = security.unseal(row["blob"]) if row else os.environ.get(key_name(c.provider), "")
        except OSError as e:
            raise LLMError("auth", "Không mở được khóa đã lưu, có thể vì tài khoản Windows đã đổi. Hãy nhập lại khóa.") from e
    return c


def connect(c: Config):
    if PROVIDERS[c.provider]["key"] and c.provider != "compat" and not c.key:
        raise LLMError("auth", f"Chưa có khóa API cho {PROVIDERS[c.provider]['label']}. Nhập khóa trong Cài đặt.")
    if c.provider == "ollama":
        from .ollama import Ollama
        return Ollama(c)
    if c.provider == "claude":
        from .claude import Claude
        return Claude(c)
    if c.provider == "openai":
        from .openai_responses import OpenAIResponses
        return OpenAIResponses(c)
    from .openai_chat import OpenAIChat
    return OpenAIChat(c)


def estimate(text: str) -> int:
    """Ước lượng dư số token. Mã nguồn khoảng 3 ký tự mỗi token, chữ có dấu tốn hơn."""
    wide = sum(ord(ch) > 127 for ch in text)
    return (len(text) - wide) // 3 + wide + 1


def parse_args(raw) -> dict | None:
    if isinstance(raw, dict):
        return raw
    try:
        out = json.loads(raw or "{}")
    except (ValueError, TypeError):
        return None
    return out if isinstance(out, dict) else None


class Http:
    """Gọi HTTP JSON và đổi lỗi mạng, mã trạng thái thành câu người dùng hiểu được."""

    def __init__(self, c: Config, timeout: float):
        self.c = c
        self.client = httpx.Client(timeout=httpx.Timeout(timeout, connect=5), trust_env=c.place == "external", follow_redirects=False)
        self.headers = {"authorization": f"Bearer {c.key}"} if c.key else {}

    def __call__(self, method: str, path: str, body: dict | None = None) -> dict:
        try:
            r = self.client.request(method, self.c.base_url.rstrip("/") + path, json=body, headers=self.headers)
        except httpx.TimeoutException as e:
            raise LLMError("offline", f"{self.c.host} không trả lời kịp.") from e
        except httpx.HTTPError as e:
            raise LLMError("offline", f"Không kết nối được tới {self.c.host}.") from e
        if r.status_code >= 300:
            raise self.problem(r)
        try:
            return r.json()
        except ValueError as e:
            raise LLMError("bad", f"{self.c.host} trả về dữ liệu không phải JSON.") from e

    def problem(self, r) -> LLMError:
        try:
            err = r.json().get("error")
            detail = err.get("message", "") if isinstance(err, dict) else str(err or "")
        except (ValueError, AttributeError):
            detail = ""
        detail = detail.replace(self.c.key, "••••") if self.c.key else detail
        if r.status_code in (401, 403):
            return LLMError("auth", f"{self.c.host} không chấp nhận khóa API.")
        if r.status_code == 404:
            return LLMError("model", f"{self.c.host} không có model {self.c.model}.")
        if r.status_code in (429, 503, 529):
            return LLMError("busy", f"{self.c.host} đang quá tải hoặc hết hạn mức.")
        return LLMError("bad", f"{self.c.host} báo lỗi {r.status_code}: {detail[:200]}")
