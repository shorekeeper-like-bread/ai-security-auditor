"""Chạy toàn bộ bài kiểm trong vài tiến trình song song: python -X utf8 tests/run_all.py"""
import os
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENV = {**os.environ, "PYTHONUTF8": "1"}


def pytest(*args) -> tuple[int, str]:
    r = subprocess.run([sys.executable, "-m", "pytest", "-q", "--tb=short", "-p", "no:cacheprovider", *args], cwd=ROOT, env=ENV,
                       capture_output=True, text=True, encoding="utf-8", stdin=subprocess.DEVNULL)
    return r.returncode, r.stdout + r.stderr


def main() -> int:
    start = time.time()
    # bài e2e mỗi bài mở máy chủ riêng nên tách từng bài; bài unit nhanh nên chạy chung
    listed = [x for x in pytest("--collect-only", "tests/e2e")[1].splitlines() if "::" in x]
    slow = [x for x in listed if "test_life" in x or "test_ai" in x]
    jobs = [[x] for x in slow] + [["tests/unit"], ["tests/e2e/test_safety.py"], ["tests/real"]]
    failed = 0
    with ThreadPoolExecutor(max(2, min(5, (os.cpu_count() or 4) // 3))) as pool:
        for job, (code, out) in zip(jobs, pool.map(lambda j: pytest(*j), jobs), strict=True):
            print("đạt " if code == 0 else "HỎNG", job[0].rsplit("/", 1)[-1], "|", out.strip().splitlines()[-1])
            if code:
                failed += 1
                print(out[-4000:])
    print(f"{len(jobs)} nhóm, {failed} hỏng, {time.time() - start:.0f} giây")
    return bool(failed)


if __name__ == "__main__":
    raise SystemExit(main())
