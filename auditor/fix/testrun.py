"""Chạy bộ test có sẵn của dự án trên bản sao, trước và sau bản vá. Chỉ gọi khi người dùng đã đồng ý."""
import json
import os
import re
import shutil
import sys
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path

from .. import db, paths, procs
from ..intake import textio
from ..intake.walker import SKIP_DIRS
from ..scan.secret_rules import redact

TIMEOUT = 120
_PRIVATE = re.compile(r"key|token|secret|passw|credential|auth", re.I)


@dataclass
class Result:
    command: str
    code: int | None
    passed: set[str]
    failed: set[str]
    ms: int
    tail: str


def detect(root: str) -> tuple[str, list[str]] | None:
    """(kiểu, lệnh) cho bộ test của dự án, None nếu không nhận ra."""
    top = Path(root)
    has_py = any(top.glob("test_*.py")) or any(top.glob("tests/**/test_*.py")) or any(top.glob("tests/**/*_test.py"))
    if has_py:
        exe = next((str(x) for v in (".venv", "venv") for x in (top / v / "Scripts/python.exe", top / v / "bin/python") if x.exists()), sys.executable)
        return "pytest", [exe, "-X", "utf8", "-m", "pytest", "-q", "-p", "no:cacheprovider"]
    pkg = top / "package.json"
    node = shutil.which("node")
    if node and pkg.exists():
        try:
            script = json.loads(textio.read(pkg).text).get("scripts", {}).get("test", "")
        except (ValueError, AttributeError):
            return None
        if "jest" in script and (jest := top / "node_modules/jest/bin/jest.js").exists():
            return "jest", [node, str(jest), "--json", "--ci"]
        if "node" in script and "--test" in script:
            return "node", [node, "--test", "--test-reporter=tap"]
    return None


def compare(project_root: str, changes: dict[str, bytes]) -> tuple[Result, Result] | None:
    """Chạy hai lượt trên bản sao: mã gốc rồi mã đã vá."""
    found = detect(project_root)
    if not found:
        return None
    kind, cmd = found
    work = paths.sub("shadow") / db.new_id("t_")
    try:
        out = []
        for name, files in (("truoc", {}), ("sau", changes)):
            top = work / name
            shutil.copytree(paths.io_path(project_root), paths.io_path(top), ignore=shutil.ignore_patterns(*SKIP_DIRS), symlinks=True)
            for rel, data in files.items():
                textio.write_atomic(paths.inside(top, rel), data)
            out.append(_run(kind, cmd, top, project_root))
        return out[0], out[1]
    finally:
        shutil.rmtree(work, ignore_errors=True)


def broken(before: Result, after: Result) -> list[str]:
    """Test đang xanh mà bản vá làm đỏ hoặc biến mất."""
    return sorted(before.passed - after.passed)


def _run(kind: str, cmd: list[str], cwd: Path, original: str) -> Result:
    env = {k: v for k, v in os.environ.items() if not _PRIVATE.search(k)}
    env |= {"PYTHONDONTWRITEBYTECODE": "1", "CI": "1", "NODE_PATH": os.path.join(original, "node_modules")}
    report = cwd / ".aisec-test.xml"
    args = [*cmd, f"--junitxml={report}"] if kind == "pytest" else cmd
    start = time.monotonic()
    code, text = procs.run(args, TIMEOUT, cwd=str(cwd), env=env)
    ms = int((time.monotonic() - start) * 1000)
    passed, failed = {"pytest": _junit, "jest": _jest, "node": _tap}[kind](text, report)
    if code is None:
        text += f"\nQuá {TIMEOUT} giây nên đã dừng."
    shown = " ".join(["python" if kind == "pytest" else "node", *(os.path.basename(c) if os.sep in c else c for c in cmd[1:])])
    return Result(shown, code, passed, failed, ms, redact(text[-4000:]))


def _junit(_: str, report: Path) -> tuple[set, set]:
    if not report.exists():
        return set(), set()
    passed, failed = set(), set()
    for case in ET.parse(report).iter("testcase"):      # file do pytest vừa chạy ghi ra, không phải dữ liệu tải về
        name = f"{case.get('classname')}::{case.get('name')}"
        kinds = {c.tag for c in case}
        if kinds & {"failure", "error"}:
            failed.add(name)
        elif "skipped" not in kinds:
            passed.add(name)
    return passed, failed


def _jest(text: str, _) -> tuple[set, set]:
    i = text.find('{"num')
    try:
        data = json.JSONDecoder().raw_decode(text[i:])[0] if i >= 0 else {}
    except ValueError:
        data = {}
    tests = [t for f in data.get("testResults", []) for t in f.get("assertionResults", [])]
    return ({t["fullName"] for t in tests if t["status"] == "passed"}, {t["fullName"] for t in tests if t["status"] == "failed"})


def _tap(text: str, _) -> tuple[set, set]:
    found = re.findall(r"^\s*(not ok|ok) \d+ - (.*?)(?: # .*)?$", text, re.M)
    return {n for k, n in found if k == "ok"}, {n for k, n in found if k == "not ok"}
