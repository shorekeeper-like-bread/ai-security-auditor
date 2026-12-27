"""Cài đặt: tạo môi trường Python riêng, cài thư viện, thử từng ngôn ngữ. Chạy lại nhiều lần vẫn an toàn."""
import hashlib
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HOME = Path(os.environ.get("AISEC_HOME") or Path.home() / ".aisec")
BIN = "Scripts/python.exe" if os.name == "nt" else "bin/python"


def run(*args) -> int:
    return subprocess.call([str(a) for a in args], cwd=ROOT)


def works(python: Path) -> bool:
    try:
        out = subprocess.run([str(python), "-c", "import sys, pip; print(*sys.version_info[:2])"],
                             capture_output=True, text=True, timeout=60)
    except OSError:
        return False
    return out.returncode == 0 and out.stdout.split() == [str(v) for v in sys.version_info[:2]]


def install(name: str, requirements: Path) -> Path | None:
    """Tạo môi trường `name` và cài đúng các bản đã ghim. Bỏ qua khi danh sách không đổi."""
    env = HOME / name
    python = env / BIN
    want = hashlib.sha256(requirements.read_bytes() + sys.version.encode()).hexdigest()
    stamp = env / ".requirements.sha256"
    if works(python) and stamp.exists() and stamp.read_text() == want:
        print(f"  Thư viện trong {env} đã đủ, bỏ qua bước cài.")
        return python
    if not works(python):
        print(f"  Tạo môi trường Python tại {env}")
        if run(sys.executable, "-m", "venv", "--clear", env):
            return None
    print("  Cài thư viện (lần đầu mất vài phút, cần có mạng)...")
    if run(python, "-m", "pip", "install", "--quiet", "--disable-pip-version-check", "--no-input",
           "--only-binary=:all:", "-r", requirements):
        return None
    stamp.write_text(want)
    return python


def main() -> int:
    print("\n== AI Security Auditor: cài đặt ==\n")
    print(f"  Python {sys.version.split()[0]} tại {sys.executable}")
    HOME.mkdir(parents=True, exist_ok=True)
    python = install("venv", ROOT / "requirements.txt")
    if not python:
        print("\n  Cài thư viện chưa xong. Kiểm tra mạng (hoặc proxy của công ty) rồi chạy lại setup.bat.")
        return 1
    if "/semgrep" in sys.argv:
        print("\n  Cài Semgrep vào môi trường riêng")
        if not install("semgrep", ROOT / "requirements-semgrep.txt"):
            print("  Semgrep chưa cài được. Phần mềm vẫn chạy đủ bằng bộ luật tích hợp.")
    print()
    if run(python, "-m", "auditor.system"):
        print("\n  Có ngôn ngữ chưa phân tích được, xem dòng lỗi ở trên.")
        return 1
    print("\n  Xong. Bấm đúp run.bat để mở phần mềm.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
