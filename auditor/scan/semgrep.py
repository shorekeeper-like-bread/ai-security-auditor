"""Bộ quét phụ Semgrep, chỉ dùng luật có sẵn trong rules/semgrep và không gọi mạng."""
import json
import os
import subprocess

from .. import paths, procs
from ..index import ir
from . import catalog

RULES = paths.ROOT / "rules" / "semgrep"
SECONDS = 300
_CHUNK = 20_000       # dòng lệnh Windows tối đa 32.767 ký tự


class Failed(Exception):
    """Semgrep không cho kết quả dùng được. Phần mềm vẫn còn bộ luật tích hợp."""


def run(root: str, p) -> list[dict]:
    """Quét đúng những file phần mềm đã đọc được. Trả [{rule, rel, line, end, source}]"""
    from ..system import semgrep_exe
    env = {**os.environ, "PYTHONUTF8": "1", "SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0",
           "SEMGREP_SETTINGS_FILE": str(paths.home() / "semgrep-settings.yml"), "SEMGREP_LOG_FILE": str(paths.home() / "semgrep.log"),
           # chặn mọi đường ra mạng, kể cả khi một bản Semgrep sau này đổi mặc định
           "HTTP_PROXY": "http://127.0.0.1:9", "HTTPS_PROXY": "http://127.0.0.1:9", "NO_PROXY": ""}
    base = [semgrep_exe(), "scan", "--config", str(RULES), "--metrics=off", "--disable-version-check", "--json", "--quiet", "--dataflow-traces",
            "--disable-nosem", "--no-git-ignore", "--x-ignore-semgrepignore-files", "--timeout=10", "--"]
    names = {(f.raw or f.rel).replace("\\", "/"): f.rel for f in p.code}
    batches, size = [[]], 0
    for name in names:
        if size + len(name) > _CHUNK:
            batches.append([])
            size = 0
        batches[-1].append("./" + name)
        size += len(name) + 5
    out = []
    for batch in batches:
        if batch:
            out += _one([*base, *batch], root, env)
    return [r | {"rel": names[r["rel"]]} for r in out if r["rel"] in names]


def _one(cmd: list, root: str, env: dict) -> list[dict]:
    proc, group = procs.spawn(cmd, cwd=root, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        raw, err = proc.communicate(timeout=SECONDS)
    except subprocess.TimeoutExpired:
        group.kill()
        proc.communicate()
        raise Failed(f"quá {SECONDS // 60} phút chưa xong") from None
    finally:
        group.close()
    try:
        data = json.loads(raw.decode("utf-8", "replace"))
    except ValueError:
        raise Failed((err.decode("utf-8", "replace").strip().splitlines() or [f"mã lỗi {proc.returncode}"])[-1][:200]) from None
    if proc.returncode not in (0, 1) and not data.get("results"):
        raise Failed(str((data.get("errors") or [{}])[0].get("message", f"mã lỗi {proc.returncode}"))[:200])
    out = []
    for r in data["results"]:
        rule = r["extra"]["metadata"].get("aisec")
        if rule in catalog.RULES:
            out.append({"rule": rule, "rel": r["path"].replace("\\", "/").removeprefix("./"), "line": r["start"]["line"], "end": r["end"]["line"],
                        "source": _source(r["extra"].get("dataflow_trace"))})
    return out


def _source(trace) -> tuple[int, str] | None:
    """Dòng và đoạn mã nơi dữ liệu đi vào. Semgrep ghi dạng ["CliLoc", [vị trí, đoạn mã]]."""
    try:
        where, text = trace["taint_source"][1]
        return where["start"]["line"], " ".join(text.split())[:80]
    except (KeyError, IndexError, TypeError, ValueError):
        return None


def merge(p, found: list, results: list[dict]) -> list:
    """Trùng loại lỗi và dòng thì gộp; còn lại là điểm cần kiểm tra, vì bộ phân tích chính không lần ra được."""
    from ..verify.static import Finding, seal
    extra = {}
    for r in results:
        same = [f for f in found if f.rule == r["rule"] and f.rel == r["rel"] and f.line <= r["end"] and r["line"] <= f.end_line]
        for f in same:
            if "semgrep" not in f.detectors:
                f.detectors.append("semgrep")
        if same or (r["rel"], r["line"], r["rule"]) in extra:
            continue
        inside = [fn for fn in p.files[r["rel"]].module.funcs.values() if fn.qual != ir.MODULE and fn.line <= r["line"] <= fn.end_line]
        qual = max(inside, key=lambda fn: fn.line).qual if inside else ir.MODULE
        src = r["source"]
        text = f"{src[1]} ở dòng {src[0]} có thể" if src else "Dữ liệu từ bên ngoài có thể"
        steps = [("source", r["rel"], src[0], f"{src[1]}: nơi Semgrep cho là dữ liệu đi vào")] if src and src[0] != r["line"] else []
        extra[r["rel"], r["line"], r["rule"]] = Finding(
            r["rule"], r["rel"], r["line"], r["end"], qual, "undetermined",
            f"Semgrep báo {text} đi tới chỗ này, còn bộ phân tích chính không lần ra đường đi đó. Cần người xem lại.",
            steps=[*steps, ("sink", r["rel"], r["line"], catalog.RULES[r["rule"]]["title"])], detectors=["semgrep"])
    return found + seal(p, list(extra.values()), "semgrep|")
