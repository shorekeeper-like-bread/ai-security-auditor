"""Đọc và ghi file mã nguồn mà không làm đổi bảng mã, BOM hay kiểu xuống dòng.

Đây là nơi duy nhất trong ứng dụng được ghi vào mã của người dùng.
"""
import codecs
import hashlib
import os
import time
from dataclasses import dataclass

from .. import paths

_BOMS = ((codecs.BOM_UTF8, "utf-8"), (codecs.BOM_UTF16_LE, "utf-16-le"), (codecs.BOM_UTF16_BE, "utf-16-be"))


@dataclass(slots=True)
class Text:
    raw: str        # nội dung đúng như trong file
    text: str       # đã đổi CRLF thành LF, dùng để phân tích
    encoding: str
    bom: bytes
    sha256: str
    size: int

    @property
    def eol(self) -> str:
        crlf = self.raw.count("\r\n")
        return "\r\n" if crlf * 2 > self.raw.count("\n") else "\n"

    def encode(self, raw: str) -> bytes:
        return self.bom + raw.encode(self.encoding)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def decode(data: bytes) -> Text:
    bom = b""
    for mark, enc in _BOMS:
        if data.startswith(mark):
            bom, body, encodings = mark, data[len(mark):], (enc,)
            break
    else:
        body, encodings = data, ("utf-8",)
    for enc in encodings:
        try:
            raw = body.decode(enc)
            break
        except UnicodeDecodeError:
            pass
    else:
        enc, raw = _guess(body)
    return Text(raw, raw.replace("\r\n", "\n"), enc, bom, sha(data), len(data))


def _guess(body: bytes) -> tuple[str, str]:
    from charset_normalizer import from_bytes
    best = from_bytes(body).best()
    if best:
        try:
            raw = body.decode(best.encoding)
            if raw.encode(best.encoding) == body:
                return best.encoding, raw
        except (UnicodeError, LookupError):
            pass
    return "latin-1", body.decode("latin-1")  # luôn ghi lại được đúng từng byte


def read_bytes(path) -> bytes:
    with open(paths.io_path(path), "rb") as f:
        return f.read()


def read(path) -> Text:
    return decode(read_bytes(path))


def write_atomic(path, data: bytes) -> None:
    """Ghi file tạm cạnh file đích rồi thay thế, thử lại khi trình soạn thảo đang giữ file."""
    target = paths.io_path(path)
    os.makedirs(os.path.dirname(target), exist_ok=True)
    tmp = f"{target}.aisec-{os.getpid()}.tmp"
    try:
        with open(tmp, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        for attempt in range(5):
            try:
                os.replace(tmp, target)
                return
            except PermissionError:
                if attempt == 4:
                    raise
                time.sleep(0.4)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
