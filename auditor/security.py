"""Chặn trang web lạ gọi vào ứng dụng, và mã hóa khóa API bằng tài khoản Windows của người dùng."""
import ctypes
import os
import secrets

TOKEN = secrets.token_urlsafe(32)
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
       "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
_HEADERS = {
    "content-security-policy": CSP,
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "cache-control": "no-store",
    "cross-origin-opener-policy": "same-origin",
    "cross-origin-resource-policy": "same-origin",
}


def token_ok(value: str | None) -> bool:
    return secrets.compare_digest((value or "").encode(), TOKEN.encode())


class Guard:
    """Kiểm Host (chống DNS rebinding), Origin và token trước khi yêu cầu chạm tới ứng dụng."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] not in ("http", "websocket"):
            return await self.app(scope, receive, send)
        head = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope["headers"]}
        hosts = {f"{h}:{scope['server'][1]}" for h in ("127.0.0.1", "localhost")}
        ok = head.get("host") in hosts
        if ok and "origin" in head:
            ok = head["origin"] in {"http://" + h for h in hosts}
        if ok and scope["type"] == "websocket":
            ok = "origin" in head  # trình duyệt luôn gửi Origin khi mở WebSocket
        elif ok and scope["path"].startswith("/api") and scope["path"] != "/api/health":
            ok = token_ok(head.get("x-aisec-token"))
        if not ok:
            return await self._reject(scope, receive, send)

        async def send_with_headers(msg):
            if msg["type"] == "http.response.start":
                have = {k.lower() for k, _ in msg["headers"]}
                msg["headers"] = [*msg["headers"], *((k.encode(), v.encode()) for k, v in _HEADERS.items()
                                                     if k.encode() not in have)]
            await send(msg)

        await self.app(scope, receive, send_with_headers)

    @staticmethod
    async def _reject(scope, receive, send):
        if scope["type"] == "websocket":
            await receive()
            return await send({"type": "websocket.close", "code": 1008})
        body = ('{"error":{"code":"FORBIDDEN","message":"Yêu cầu không đến từ giao diện của ứng dụng.",'
                '"hint":"Mở lại trang bằng địa chỉ hiện trong cửa sổ run.bat."}}').encode()
        await send({"type": "http.response.start", "status": 403,
                    "headers": [(b"content-type", b"application/json; charset=utf-8")]})
        await send({"type": "http.response.body", "body": body})


class _Blob(ctypes.Structure):
    _fields_ = [("n", ctypes.c_uint32), ("p", ctypes.c_void_p)]


def _dpapi(fn: str, data: bytes) -> bytes:
    if os.name != "nt":
        raise OSError("DPAPI chỉ có trên Windows")
    buf = ctypes.create_string_buffer(data, len(data))
    src, out = _Blob(len(data), ctypes.cast(buf, ctypes.c_void_p).value), _Blob()
    # cờ 1: không bao giờ hiện hộp thoại
    if not getattr(ctypes.windll.crypt32, fn)(ctypes.byref(src), None, None, None, None, 1, ctypes.byref(out)):
        raise ctypes.WinError()
    try:
        return ctypes.string_at(out.p, out.n)
    finally:
        ctypes.windll.kernel32.LocalFree(ctypes.c_void_p(out.p))


def seal(text: str) -> bytes:
    return _dpapi("CryptProtectData", text.encode())


def unseal(blob: bytes) -> str:
    return _dpapi("CryptUnprotectData", blob).decode()
