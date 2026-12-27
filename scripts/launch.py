"""Mở máy chủ cục bộ rồi mở trình duyệt. Chạy bằng Python trong môi trường riêng."""
import argparse
import json
import os
import socket
import sys
import threading
import time
import urllib.request
import webbrowser
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from auditor import paths  # noqa: E402
from auditor.config import APP_ID, HOST, PORT, PORT_LAST  # noqa: E402

_direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def health(port: int) -> dict | None:
    try:
        with _direct.open(f"http://{HOST}:{port}/api/health", timeout=1) as r:
            return json.load(r)
    except (OSError, ValueError):
        return None


def free(port: int) -> bool:
    with socket.socket() as s:
        s.setsockopt(socket.SOL_SOCKET, getattr(socket, "SO_EXCLUSIVEADDRUSE", socket.SO_REUSEADDR), 1)
        try:
            s.bind((HOST, port))
            return True
        except OSError:
            return False


def open_when_ready(port: int, browser: bool) -> None:
    url = f"http://{HOST}:{port}"
    for _ in range(100):
        if health(port):
            print(f"\n  Phần mềm đang chạy tại {url}\n  Giữ cửa sổ này mở. Muốn tắt: nhấn Ctrl+C hoặc đóng cửa sổ.\n",
                  flush=True)
            if browser:
                webbrowser.open(url)
            return
        time.sleep(0.1)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int)
    ap.add_argument("--no-browser", action="store_true")
    a = ap.parse_args()
    for port in [a.port] if a.port else range(PORT, PORT_LAST + 1):
        if free(port):
            break
        up = health(port)
        if up and up.get("app") == APP_ID and up.get("home") == str(paths.home()):
            print(f"  Phần mềm đã chạy sẵn tại http://{HOST}:{port}")
            if not a.no_browser:
                webbrowser.open(f"http://{HOST}:{port}")
            return 0
    else:
        print(f"  Các cổng {PORT} đến {PORT_LAST} đều bận. Tắt bớt chương trình rồi chạy lại." if not a.port
              else f"  Cổng {a.port} đang bận.")
        return 1
    os.chdir(ROOT)
    threading.Thread(target=open_when_ready, args=(port, not a.no_browser), daemon=True).start()
    import uvicorn
    uvicorn.run("auditor.app:app", host=HOST, port=port, log_level="warning", timeout_graceful_shutdown=2,
                ws_max_size=65536, server_header=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
