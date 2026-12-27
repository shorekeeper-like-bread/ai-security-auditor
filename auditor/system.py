"""Tình trạng máy: ngôn ngữ phân tích được, Git, Node, GPU, Ollama, Semgrep."""
import os
import shutil
import subprocess
import sys

from . import paths
from .procs import NO_WINDOW


def _version(*cmd) -> str | None:
    exe = shutil.which(cmd[0])
    if not exe:
        return None
    try:
        out = subprocess.run([exe, *cmd[1:]], capture_output=True, text=True, timeout=10, encoding="utf-8",
                             errors="replace", creationflags=NO_WINDOW)
    except (OSError, subprocess.TimeoutExpired):
        return None
    lines = out.stdout.strip().splitlines()
    return lines[0] if out.returncode == 0 and lines else None


def semgrep_exe() -> str | None:
    exe = paths.home() / "semgrep" / ("Scripts/semgrep.exe" if os.name == "nt" else "bin/semgrep")
    return str(exe) if exe.exists() else None


def ollama_models() -> list[str] | None:
    import httpx
    try:
        r = httpx.get("http://127.0.0.1:11434/api/tags", timeout=2, trust_env=False)
        return [m["name"] for m in r.json().get("models", [])]
    except (httpx.HTTPError, ValueError):
        return None


def collect() -> dict:
    from .index.parse import selftest
    return {
        "python": sys.version.split()[0],
        "languages": selftest(),
        "git": _version("git", "--version"),
        "node": _version("node", "--version"),
        "gpu": _version("nvidia-smi", "--query-gpu=name,memory.total", "--format=csv,noheader"),
        "ollama": ollama_models(),
        "semgrep": bool(semgrep_exe()),
        "home": str(paths.home()),
    }


def main() -> int:
    s = collect()
    bad = {k: v for k, v in s["languages"].items() if v}
    rows = [
        ("Ngôn ngữ", ", ".join(k for k, v in s["languages"].items() if not v)),
        ("Git", s["git"] or "không có. Chỉ mất tính năng dán link Git."),
        ("Node", s["node"] or "không có. Chỉ mất bước kiểm cú pháp và chạy test JavaScript."),
        ("GPU", s["gpu"] or "không thấy GPU NVIDIA. AI trên máy vẫn chạy nhưng chậm."),
        ("Ollama", "đang chạy, có " + (", ".join(s["ollama"]) or "chưa có model nào") if s["ollama"] is not None
         else "chưa chạy. Vẫn dùng được chế độ Quét nhanh."),
        ("Semgrep", "đã cài" if s["semgrep"] else "không dùng. Muốn thêm: setup.bat /semgrep"),
        ("Dữ liệu", s["home"]),
    ]
    for name, value in rows:
        print(f"  {name:<9} {value}")
    for lang, err in bad.items():
        print(f"  LỖI {lang}: {err}")
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
