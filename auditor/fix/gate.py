"""Cổng kiểm bản vá: áp thử trong bộ nhớ, kiểm cú pháp, chạy lại toàn bộ phân tích rồi so với trước."""
import json
import posixpath
import shutil
import subprocess
import tempfile
import warnings
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from .. import paths, procs
from ..index import parse
from ..intake import textio
from ..scan.engine import analyze
from ..verify.static import judge
from . import edits as ed

MAX_CHANGED = 40


@dataclass
class Trial:
    ok: bool
    checks: list[dict]
    diff: str = ""
    files: list[dict] = field(default_factory=list)     # path, before_sha, after_sha, encoding, eol
    data: dict[str, bytes] = field(default_factory=dict)


def _key(f) -> tuple:
    return f.rule, f.rel, f.place


def _open(findings) -> Counter:
    return Counter(_key(f) for f in findings if f.verdict != "safe")


def _python_ok(text: str) -> bool:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            compile(text, "x", "exec", dont_inherit=True)
        return True
    except (SyntaxError, ValueError):
        return False


def _node_ok(rel: str, text: str) -> bool | None:
    node, ext = shutil.which("node"), posixpath.splitext(rel)[1]
    if not node or ext not in (".js", ".mjs", ".cjs"):
        return None
    if ext == ".js":
        ext = ".mjs" if any(x.startswith(("import ", "export ")) for x in text.split("\n")) else ".cjs"
    with tempfile.TemporaryDirectory(dir=paths.sub("shadow")) as d:
        f = Path(d) / f"x{ext}"
        f.write_text(text, encoding="utf-8")
        try:
            return subprocess.run([node, "--check", str(f)], capture_output=True, timeout=20, creationflags=procs.NO_WINDOW).returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            return None


def syntax_problem(rel: str, lang: str | None, before: str, after: str) -> str:
    if lang and parse.syntax_errors(lang, after) > parse.syntax_errors(lang, before):
        return f"{rel} có chỗ sai cú pháp sau khi vá"
    if lang == "python" and _python_ok(before) and not _python_ok(after):
        return f"Python không biên dịch được {rel} sau khi vá"
    if lang == "javascript" and _node_ok(rel, after) is False and _node_ok(rel, before):
        return f"Node không đọc được {rel} sau khi vá"
    return ""


def patched(project, edits: list[dict], shared: dict[str, set]) -> tuple[dict[str, bytes], str, list[dict]]:
    """Nội dung mới của từng file, diff và thông tin để lưu."""
    data, diffs, files = {}, [], []
    for rel in dict.fromkeys(e["file"] for e in edits):
        full = paths.inside(project.root, project.files[rel].raw if rel in project.files else rel)
        try:
            t = textio.read(full)
            created = False
        except FileNotFoundError:
            t, created = textio.decode(b""), True
        eol = t.eol if t.raw else "\n"
        raw = ed.apply(t.raw, eol, [e for e in edits if e["file"] == rel], shared.get(rel, set()))
        if raw == t.raw:
            continue
        data[rel] = t.encode(raw)
        diffs.append(ed.unified(rel, t.raw, raw, created))
        files.append({"path": rel, "before_sha": "" if created else t.sha256, "after_sha": textio.sha(data[rel]), "encoding": t.encoding, "eol": eol})
    return data, "".join(diffs), files


def trial(project, base: list, target, edits: list[dict], shared: dict[str, set], allowed: set[str] | None = None) -> Trial:
    """base: kết luận trước khi vá. target: phát hiện cần vá. allowed: file mà bản vá được phép chạm vào."""
    checks = []

    def check(name: str, problem: str) -> bool:
        checks.append({"name": name, "ok": not problem, "detail": problem})
        return not problem

    names = ("Đoạn cũ khớp đúng một chỗ", "Chỉ sửa phần liên quan", "Không sai cú pháp", "Lỗi không còn khi phân tích lại", "Không sinh lỗi mới")
    try:
        data, diff, files = patched(project, edits, shared)
        problem = "" if data else "Bản vá không thay đổi gì."
    except (ed.EditError, UnicodeEncodeError, ValueError, OSError) as e:
        data, diff, files = {}, "", []
        problem = "Chữ trong bản vá không viết được bằng bảng mã của file." if isinstance(e, UnicodeEncodeError) else str(e)
    if data and any("\ue000" in x["new"] or "\0" in x["new"] or "\\u0000" in x["new"] and "\\u0000" not in x["old"]
                    for x in edits if x["kind"] == "replace"):
        problem = "Đoạn mới còn chỗ chưa điền."
    if not check(names[0], problem):
        checks += [{"name": n, "ok": False, "detail": "chưa kiểm vì bước đầu không đạt"} for n in names[1:]]
        return Trial(False, checks, diff, files, data)
    extra = sorted(set(data) - allowed) if allowed is not None else []
    size = ed.changed_lines(diff)
    check(names[1], f"chạm vào file không liên quan: {', '.join(extra)}" if extra else f"đổi {size} dòng, tối đa {MAX_CHANGED}" if size > MAX_CHANGED else "")
    new = project.overlay(data)
    problem = next((x for rel in data if (x := syntax_problem(
        rel, new.files[rel].lang, project.files[rel].text if rel in project.files else "", new.files[rel].text))), "")
    if check(names[2], problem):
        before, after = _open(base), _open(judge(analyze(new)))
        check(names[3], "" if after[_key(target)] < before[_key(target)] else "phân tích lại vẫn thấy lỗi này")
        fresh = after - before
        check(names[4], ", ".join(f"{rule} tại {rel}" for rule, rel, _ in fresh))
    else:
        checks += [{"name": n, "ok": False, "detail": "chưa kiểm vì sai cú pháp"} for n in names[3:]]
    return Trial(all(c["ok"] for c in checks), checks, diff, files, data)


def edits_of(project, fix) -> list[dict]:
    out = [e for rel, spans in fix.spans.items() for e in ed.from_spans(rel, project.files[rel].text, spans)]
    return json.loads(json.dumps(out + fix.ensure))
