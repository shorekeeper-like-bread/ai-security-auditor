"""Giải nén ZIP không tin cậy: kiểm mọi mục trước khi ghi byte đầu tiên."""
import os
import re
import stat
import zipfile

from .. import paths
from ..config import ZIP_MAX_ENTRIES, ZIP_MAX_RATIO, ZIP_MAX_UNPACKED

_RESERVED = re.compile(r"^(con|prn|aux|nul|com[0-9¹²³]|lpt[0-9¹²³])(\..*)?$", re.I)
_BAD_CHARS = re.compile(r'[<>:"|?*\x00-\x1f]')


class BadZip(ValueError):
    pass


def _name(info: zipfile.ZipInfo) -> str:
    if info.flag_bits & 0x800:
        return info.orig_filename
    raw = info.orig_filename.encode("cp437", "replace")
    for enc in ("utf-8", "cp1258"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            pass
    return info.orig_filename


def _check_name(name: str) -> str:
    rel = name.replace("\\", "/")
    parts = [p for p in rel.split("/") if p]
    if rel.startswith("/") or re.match(r"^[a-zA-Z]:", rel) or ".." in parts:
        raise BadZip(f"Mục “{name}” trỏ ra ngoài thư mục giải nén.")
    for p in parts:
        if _RESERVED.match(p) or p != p.rstrip(". ") or _BAD_CHARS.search(p):
            if p != ".":
                raise BadZip(f"Mục “{name}” có tên mà Windows không cho phép.")
    return "/".join(p for p in parts if p != ".")


def plan(path) -> list[tuple[zipfile.ZipInfo, str]]:
    """Trả danh sách mục sẽ giải nén. Có một mục xấu thì từ chối cả file."""
    try:
        with zipfile.ZipFile(path) as z:
            infos = z.infolist()
    except (zipfile.BadZipFile, OSError, NotImplementedError) as e:
        raise BadZip("File này không phải ZIP hợp lệ hoặc đã hỏng.") from e
    if len(infos) > ZIP_MAX_ENTRIES:
        raise BadZip(f"ZIP có {len(infos):,} mục, tối đa là {ZIP_MAX_ENTRIES:,}.")
    out, total = [], 0
    for info in infos:
        rel = _check_name(_name(info))
        if stat.S_ISLNK(info.external_attr >> 16):
            raise BadZip(f"Mục “{rel}” là liên kết tượng trưng.")
        if info.flag_bits & 1:
            raise BadZip("ZIP có mật khẩu. Hãy giải nén rồi chọn thư mục.")
        total += info.file_size
        if rel and not info.is_dir():
            out.append((info, rel))
    if total > ZIP_MAX_UNPACKED:
        raise BadZip("ZIP bung ra hơn 1 GB.")
    if total > 10 * 1024**2 and total > ZIP_MAX_RATIO * max(1, os.path.getsize(path)):
        raise BadZip("ZIP có tỉ lệ nén bất thường, giống bom nén.")
    if not out:
        raise BadZip("ZIP không có file nào.")
    return out


def extract(path, dest, on_file=lambda done, total: None) -> int:
    items = plan(path)
    left = ZIP_MAX_UNPACKED
    with zipfile.ZipFile(path) as z:
        for i, (info, rel) in enumerate(items, 1):
            target = paths.io_path(os.path.join(dest, rel))
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with z.open(info) as src, open(target, "wb") as dst:
                while chunk := src.read(1 << 16):
                    left -= len(chunk)  # kích thước ghi trong ZIP có thể nói dối
                    if left < 0:
                        raise BadZip("ZIP bung ra hơn 1 GB.")
                    dst.write(chunk)
            on_file(i, len(items))
    return len(items)
