"""Đường dẫn dữ liệu của ứng dụng và cách mở đường dẫn dài trên Windows."""
import os
import unicodedata
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = ROOT / "sample_vulnerable_app"


def home() -> Path:
    return Path(os.environ.get("AISEC_HOME") or Path.home() / ".aisec")


def sub(name: str) -> Path:
    p = home() / name
    p.mkdir(parents=True, exist_ok=True)
    return p


def db_path() -> Path:
    home().mkdir(parents=True, exist_ok=True)
    return home() / "auditor.db"


def nfc(rel: str) -> str:
    return unicodedata.normalize("NFC", rel.replace("\\", "/"))


def io_path(path) -> str:
    """Đường dẫn để mở file. Windows giới hạn 259 ký tự nếu không có tiền tố này."""
    p = os.path.abspath(path)
    if os.name != "nt" or len(p) < 240 or p.startswith("\\\\?\\"):
        return p
    return "\\\\?\\UNC\\" + p[2:] if p.startswith("\\\\") else "\\\\?\\" + p


def inside(root, rel: str) -> str:
    """Ghép đường dẫn tương đối vào gốc, từ chối mọi cách thoát ra ngoài gốc."""
    base = os.path.realpath(root)
    full = os.path.realpath(os.path.join(base, rel))
    if os.path.normcase(full) != os.path.normcase(base) and not os.path.normcase(full).startswith(
        os.path.normcase(base).rstrip("\\/") + os.sep
    ):
        raise ValueError("Đường dẫn nằm ngoài dự án")
    return full
