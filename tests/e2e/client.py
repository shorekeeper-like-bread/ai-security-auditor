"""Chạy máy chủ thật trong tiến trình riêng để kiểm thử qua HTTP và WebSocket."""
import json
import os
import re
import socket
import subprocess
import sys
import time

import httpx

from auditor import paths


class Server:
    def __init__(self, home, extra: dict | None = None):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        self.url = f"http://127.0.0.1:{self.port}"
        self.log = open(os.path.join(home, "server.log"), "ab")
        self.proc = subprocess.Popen([sys.executable, "-X", "utf8", "-m", "uvicorn", "auditor.app:app", "--port", str(self.port), "--log-level", "warning"],
                                     cwd=paths.ROOT, env={**os.environ, "AISEC_HOME": str(home), **(extra or {})}, stdout=self.log, stderr=self.log)
        for _ in range(100):
            try:
                if httpx.get(self.url + "/api/health", trust_env=False).status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(0.1)
        page = httpx.get(self.url + "/", trust_env=False).text
        self.token = re.search(r'name="aisec-token" content="([^"]+)"', page)[1]
        self.http = httpx.Client(base_url=self.url, headers={"x-aisec-token": self.token}, timeout=60, trust_env=False)

    def __call__(self, method: str, path: str, ok: bool = True, **kw):
        r = self.http.request(method, "/api" + path, **kw)
        if ok:
            assert r.status_code < 300, (path, r.status_code, r.text)
        return r.json() if "json" in r.headers.get("content-type", "") else r

    def wait(self, scan_id: str, *types: str, after: int = 0, seconds: float = 60) -> dict:
        end = time.time() + seconds
        while time.time() < end:
            for e in self("GET", f"/scans/{scan_id}/events?after={after}"):
                after = e["seq"]
                if e["type"] in types:
                    return e
            time.sleep(0.1)
        raise AssertionError(f"không thấy {types}")

    def last(self, scan_id: str) -> int:
        return max((e["seq"] for e in self("GET", f"/scans/{scan_id}/events")), default=0)

    def scan(self, project: str, mode: str = "quick", seconds: float = 60) -> dict:
        s = self("POST", "/scans", json={"project_id": project, "mode": mode})
        self.wait(s["id"], "done", seconds=seconds)
        return self("GET", f"/scans/{s['id']}")

    def act(self, scan_id: str, path: str, *types: str, body: dict | None = None, seconds: float = 90) -> dict:
        after = self.last(scan_id)
        self("POST", path, json=body or {})
        return self.wait(scan_id, *types, after=after, seconds=seconds)

    def stop(self) -> None:
        self.http.close()
        self.proc.terminate()
        self.proc.wait(10)
        self.log.close()


def show(value) -> str:
    return json.dumps(value, ensure_ascii=False, indent=1)
