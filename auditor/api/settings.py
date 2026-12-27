"""Cài đặt AI, khóa, đồng ý gửi mã ra ngoài, nhật ký đã gửi, dung lượng dữ liệu."""
import json
import os
import subprocess
from typing import Literal
from urllib.parse import urlsplit

from fastapi import APIRouter
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from .. import db, paths, security
from ..config import AI_DEFAULTS
from ..llm import base, probe
from ..models import ApiError, found

router = APIRouter(prefix="/api")
_SMALL = {"type": "object", "additionalProperties": False, "required": ["file", "line"],
          "properties": {"file": {"type": "string"}, "line": {"type": "integer"}}}
_TOOL = {"name": "read_line", "description": "Read one line of a file.", "parameters": _SMALL}


class AiConfig(BaseModel):
    provider: Literal["ollama", "compat", "claude", "openai", "gemini"]
    base_url: str = Field(default="", max_length=300)
    model: str = Field(max_length=200)
    num_ctx: int = Field(default=8192, ge=4096, le=262_144)
    max_steps: int = Field(default=6, ge=1, le=12)


class Key(BaseModel):
    provider: Literal["compat", "claude", "openai", "gemini"]
    key: str = Field(min_length=1, max_length=500)


class Consent(BaseModel):
    project_id: str
    host: str


def _config(conn) -> base.Config:
    try:
        return base.config(conn)
    except base.LLMError as e:
        raise ApiError(409, "KEY_LOST", str(e)) from e


def _ai(conn) -> dict:
    raw = {**AI_DEFAULTS, **db.get_setting(conn, "ai", {})}
    c = base.Config(**{k: raw[k] for k in AI_DEFAULTS})
    hints = {r["name"].removeprefix("llm:"): r["hint"] for r in conn.execute("SELECT name, hint FROM secrets")}
    for p in base.PROVIDERS:
        if p not in hints and os.environ.get(base.key_name(p)):
            hints[p] = "chỉ giữ tới khi tắt ứng dụng"
    return {**{k: raw[k] for k in AI_DEFAULTS}, "host": c.host, "place": c.place, "probe": probe.known(conn, c), "keys": hints,
            "providers": [{"id": k, **{x: v[x] for x in ("label", "base_url", "key", "fixed", "retention")}} for k, v in base.PROVIDERS.items()]}


@router.get("/settings/ai")
def get_ai():
    with db.open_db() as conn:
        return _ai(conn)


@router.put("/settings/ai")
def put_ai(body: AiConfig):
    d = body.model_dump()
    known = base.PROVIDERS[body.provider]
    d["base_url"] = known["base_url"] if known["fixed"] or not body.base_url.strip() else body.base_url.strip().rstrip("/")
    d["model"] = body.model.strip()
    u = urlsplit(d["base_url"])
    if u.scheme not in ("http", "https") or not u.hostname or u.username or u.password or u.query or u.fragment:
        raise ApiError(422, "BAD_URL", "Địa chỉ máy chủ AI chưa đúng.", "Ví dụ đúng: http://127.0.0.1:11434")
    if u.scheme == "http" and base.Config(**d).place == "external" and body.provider != "ollama":
        raise ApiError(422, "PLAIN_HTTP", "Máy chủ ngoài mạng phải dùng địa chỉ https.", "http sẽ để lộ mã nguồn trên đường truyền.")
    with db.open_db() as conn:
        db.set_setting(conn, "ai", d)
        return _ai(conn)


@router.put("/settings/ai/key")
def put_key(body: Key):
    key = body.key.strip()
    if not key or not key.isascii() or any(c.isspace() for c in key):
        raise ApiError(422, "BAD_KEY", "Khóa API có ký tự lạ.", "Sao chép lại khóa, không kèm dấu cách.")
    with db.open_db() as conn:
        try:
            conn.execute("INSERT OR REPLACE INTO secrets(name,blob,hint) VALUES(?,?,?)",
                         (f"llm:{body.provider}", security.seal(key), "••••" + key[-4:] if len(key) >= 16 else "••••"))
            saved = True
        except OSError:
            os.environ[base.key_name(body.provider)] = key      # worker nhận qua biến môi trường, không ghi ra đĩa
            saved = False
        return {**_ai(conn), "saved": saved}


@router.delete("/settings/ai/key")
def delete_key(provider: Literal["compat", "claude", "openai", "gemini"]):
    os.environ.pop(base.key_name(provider), None)
    with db.open_db() as conn:
        conn.execute("DELETE FROM secrets WHERE name=?", (f"llm:{provider}",))
        return _ai(conn)


@router.get("/settings/ai/models")
def models():
    with db.open_db() as conn:
        c = _config(conn)
    try:
        return {"models": base.connect(c).models()}
    except base.LLMError as e:
        raise ApiError(502, "AI_" + e.kind.upper(), str(e)) from e


def _fix(c: base.Config, kind: str) -> str:
    if kind == "model" and c.provider == "ollama":
        return f"ollama pull {c.model}"
    if kind == "offline":
        return "ollama serve" if c.provider == "ollama" else ""
    return ""


def _test(c: base.Config):
    """Phát từng bước kiểm. level: ok, warn, bad. fix là lệnh cần gõ, nếu có."""
    def step(name, level, detail="", fix=""):
        return {"step": name, "level": level, "detail": detail, "fix": fix}
    now = "Kết nối máy chủ"
    try:
        a = base.connect(c)
        names = a.models()
        yield step(now, "ok", c.host)
        now = "Có model đã chọn"
        if c.model not in names and f"{c.model}:latest" not in names:
            raise base.LLMError("model", f"{c.host} không có model {c.model or '(chưa chọn)'}.")
        yield step(now, "ok", c.model)
        now = "Trả lời đúng khuôn JSON"
        ask = [{"role": "user", "content": "Give the location app.py line 12 as JSON."}]
        r = a.chat("You fill in JSON.", ask, _SMALL, None, 300)
        from ..verify.agent import parse
        got, _ = parse(r.text, _SMALL)
        if got != {"file": "app.py", "line": 12}:
            raise base.LLMError("bad", "Model không trả đúng JSON theo khuôn.")
        speed = r.tokens_out / r.seconds if r.seconds else 0
        yield step(now, "ok", f"{speed:.0f} token mỗi giây" if speed else "")
        now = "Gọi được công cụ"
        try:
            r = a.chat("Use the tool to read code.", [{"role": "user", "content": "Read line 12 of app.py."}], None, [_TOOL], 300)
            fine = bool(r.calls) and r.calls[0].name == "read_line" and r.calls[0].args == {"file": "app.py", "line": 12}
        except base.LLMError as e:
            if e.kind in ("offline", "auth"):
                raise
            fine = False
        yield step(now, "ok" if fine else "warn", "" if fine else "AI chỉ đọc được phần mã chọn sẵn, độ sâu giảm.")
        now = "Độ dài ngữ cảnh"
        real = a.context()
        if real is None:
            yield step(now, "ok", f"dùng mức {c.num_ctx} token đã đặt")
        else:
            yield step(now, "ok" if real >= c.num_ctx else "warn", f"{real} token" + (
                "" if real >= c.num_ctx else f", nhỏ hơn mức {c.num_ctx} đã đặt. Hãy đặt lại bằng {real} hoặc tăng ở máy chủ AI."))
        now = "Độ chính xác trên 8 ca mẫu"
        yield step(now, "running", "mất khoảng một đến hai phút")
        result = probe.run(a)
        if result["fatal"]:
            raise base.LLMError("busy", result["fatal"])
        with db.open_db() as conn:
            probe.remember(conn, c, result)
        yield step(now, "ok" if result["trusted"] else "warn", f"đúng {result['score']}/{result['total']}" + (
            "" if result["trusted"] else ". AI chỉ viết giải thích, không được đổi kết luận của phân tích tĩnh."))
        yield {"done": True, "level": "ok" if result["trusted"] and fine else "warn"}
    except base.LLMError as e:
        yield step(now, "bad", str(e), _fix(c, e.kind))
        yield {"done": True, "level": "bad"}


@router.post("/settings/ai/test")
def test_ai():
    with db.open_db() as conn:
        c = _config(conn)
    return StreamingResponse((db.dumps(x) + "\n" for x in _test(c)), media_type="application/x-ndjson")


@router.post("/consents")
def consent(body: Consent):
    """Đồng ý gửi mã của một dự án tới một máy chủ AI. Chỉ nhận đúng máy chủ đang được chọn."""
    with db.open_db() as conn:
        found(conn.execute("SELECT id FROM projects WHERE id=?", (body.project_id,)).fetchone(), "dự án")
        if body.host != _config(conn).host:
            raise ApiError(409, "HOST_CHANGED", "Máy chủ AI đã đổi so với lúc hỏi.", "Tải lại trang rồi xem lại danh sách.")
        with db.tx(conn):
            conn.execute("INSERT OR IGNORE INTO consents(project_id,host,created_at) VALUES(?,?,?)", (body.project_id, body.host, db.now()))
            conn.execute("UPDATE projects SET offline_only=0 WHERE id=?", (body.project_id,))
    return {"ok": True}


@router.get("/consents")
def consents():
    with db.open_db() as conn:
        return [dict(r) for r in conn.execute("SELECT c.project_id, p.name, c.host, c.created_at FROM consents c JOIN projects p ON p.id=c.project_id "
                                              "ORDER BY c.created_at DESC")]


@router.delete("/consents")
def revoke(project_id: str, host: str):
    with db.open_db() as conn, db.tx(conn):
        conn.execute("DELETE FROM consents WHERE project_id=? AND host=?", (project_id, host))
        if not conn.execute("SELECT 1 FROM consents WHERE project_id=?", (project_id,)).fetchone():
            conn.execute("UPDATE projects SET offline_only=1 WHERE id=?", (project_id,))
    return {"ok": True}


@router.get("/settings/sent")
def sent():
    """Nhật ký mã đã đưa cho AI: file nào, dòng nào, tới đâu."""
    with db.open_db() as conn:
        rows = conn.execute("SELECT a.created_at, a.provider, a.model, a.host, a.purpose, a.status, a.sent_slices, a.tokens_in, p.name AS project "
                            "FROM ai_runs a JOIN scans s ON s.id=a.scan_id JOIN projects p ON p.id=s.project_id ORDER BY a.id DESC LIMIT 200")
        out = []
        for r in rows:
            d = dict(r)
            d["sent_slices"] = json.loads(r["sent_slices"])
            c = base.Config(r["provider"], "http://" + r["host"], r["model"], 0, 0)
            d["place"] = c.place
            out.append(d)
        return out


@router.get("/settings/storage")
def storage():
    total = {}
    for name in ("ws", "backups", "cache", "logs"):
        top = paths.sub(name)
        total[name] = sum(os.path.getsize(os.path.join(d, f)) for d, _, files in os.walk(paths.io_path(top)) for f in files
                          if os.path.exists(os.path.join(d, f)))
    total["db"] = sum(p.stat().st_size for p in paths.home().glob("auditor.db*"))
    return {"home": str(paths.home()), "bytes": total}


@router.post("/settings/open-home")
def open_home():
    if os.name != "nt":
        raise ApiError(501, "NO_EXPLORER", f"Mở thư mục này bằng tay: {paths.home()}")
    subprocess.Popen(["explorer.exe", str(paths.home())])
    return {"ok": True}
