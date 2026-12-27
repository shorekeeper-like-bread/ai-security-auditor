"""Gói ngữ cảnh gửi AI: đúng các đoạn mã trên đường đi của dữ liệu, đã che khóa, có giới hạn độ dài."""
import re

from ..index import ir
from ..llm.base import estimate
from ..scan import catalog
from ..scan.secret_rules import redact

NAMES = {"sqli": "SQL injection", "cmdi": "OS command injection", "eval": "dynamic code execution", "deser": "unsafe deserialization",
         "path": "path traversal", "ssrf": "server-side request forgery", "secret": "hardcoded secret", "jwt": "JWT signature not verified",
         "authn": "state-changing endpoint without login", "idor": "missing record ownership check (IDOR)", "xss": "cross-site scripting",
         "cors": "CORS open to any origin with credentials", "debug": "debug mode enabled"}
KINDS = {
    "bound_parameters": "value passed as a bound SQL parameter, not concatenated", "numeric_cast": "int(), Number() or a digits-only check. The result has no quotes or letters, so it is harmless even when concatenated",
    "allow_list": "value is looked up in, or compared with, a fixed list or dict from the code, or must match an anchored full-string pattern of "
                  "safe characters. Only the fixed texts can come out, so it is harmless even when concatenated",
    "path_containment": "path made absolute first (realpath, resolve), which already removes every .. part, then required to start with the "
                        "base folder plus a separator. After that only files inside the base folder are possible",
    "output_escaping": "HTML escaping of < > & and quotes", "argument_list": "program started from an argument list without a shell",
    "ownership_check": "query or comparison ties the record to the logged-in user", "auth_guard": "login check before the handler runs",
    "safe_loader": "loader that builds plain data only",
}
_AS = {"pattern": "allow_list", "constant": "allow_list", "fixed_host": "allow_list"}


def fits(rule: str) -> list[str]:
    """Loại lớp bảo vệ có tác dụng với luật này, theo tên dùng trong schema của AI."""
    return sorted({_AS.get(k, k) for k in catalog.FITS[rule]} & set(KINDS))


def func_at(f, line: int):
    """Hàm nhỏ nhất chứa dòng này."""
    inside = [fn for fn in f.module.funcs.values() if fn.line <= line <= fn.end_line and fn.kind != "module"] if f.module else []
    return min(inside, key=lambda fn: fn.end_line - fn.line) if inside else None


def _start(f, fn) -> int:
    """Tính cả các dòng decorator phía trên."""
    line = fn.line
    while line > 1 and f.lines[line - 2].strip().startswith("@"):
        line -= 1
    return line


class Pack:
    def __init__(self, project, budget: int):
        self.p, self.left, self.lines = project, budget, {}

    def add(self, rel: str, start: int, end: int) -> bool:
        f = self.p.files.get(rel)
        if not f:
            return False
        new = [n for n in range(max(1, start), min(end, len(f.lines)) + 1) if n not in self.lines.get(rel, ())]
        cost = sum(estimate(f.lines[n - 1]) + 3 for n in new)
        if cost > self.left:
            return False
        self.left -= cost
        self.lines.setdefault(rel, set()).update(new)
        return True

    def around(self, rel: str, line: int) -> None:
        f = self.p.files.get(rel)
        fn = func_at(f, line) if f else None
        if fn and fn.end_line - fn.line <= 45 and self.add(rel, _start(f, fn), fn.end_line):
            return
        if fn:
            self.add(rel, _start(f, fn), fn.line)
        self.add(rel, line - 8, line + 8) or self.add(rel, line - 2, line + 2)

    def slices(self) -> list[dict]:
        out = []
        for rel, nums in self.lines.items():
            for n in sorted(nums):
                if out and out[-1]["file"] == rel and n <= out[-1]["end"] + 2:
                    out[-1]["end"] = n
                else:
                    out.append({"file": rel, "start": n, "end": n})
        return out

    def text(self) -> str:
        return "\n".join(render(self.p, s["file"], s["start"], s["end"]) for s in self.slices())


def render(p, rel: str, start: int, end: int) -> str:
    lines = p.files[rel].lines
    body = "\n".join(f"{n}: {redact(lines[n - 1])[:400]}" for n in range(start, min(end, len(lines)) + 1))
    return f'<code file="{rel}">\n{body}\n</code>'


def _definitions(engine, pack: Pack, rel: str, line: int) -> None:
    """Dòng khai báo của hằng số và hàm mà hàm này dùng tới."""
    p = engine.p
    f = p.files[rel]
    fn = func_at(f, line)
    if not fn:
        return
    used = {n.id for n in ir.walk(fn.body) if isinstance(n, ir.Name)} | {
        d.id for d in ir.walk(fn.decorators) if isinstance(d, ir.Name)}
    for name in sorted(used):
        place = _defined(p, rel, name)
        if place:
            pack.add(*place)


def _defined(p, rel: str, name: str, depth: int = 0) -> tuple[str, int, int] | None:
    f = p.files[rel]
    m = f.module
    if name in m.funcs and m.funcs[name].kind != "module":
        fn = m.funcs[name]
        return rel, _start(f, fn), min(fn.end_line, fn.line + 25)
    for n in m.funcs[ir.MODULE].body:
        if isinstance(n, ir.Assign) and isinstance(n.target, ir.Name) and n.target.id == name:
            if isinstance(n.value, ir.Name) and n.value.id.startswith("require:"):
                break
            src = p.source(rel, n)
            return rel, n.line, n.line + min(src.count("\n"), 12)
    if name in m.imports and depth < 3:
        spec, member = m.imports[name]
        target = p.resolve(rel, spec)
        if target and not target.endswith("/") and p.files[target].module:
            return _defined(p, target, member if member and member != "default" else name, depth + 1)
    return None


def build(engine, f, budget: int) -> tuple[str, list[dict]]:
    """(tin nhắn cho AI, các đoạn mã đã đưa vào)."""
    p = engine.p
    pack = Pack(p, budget)
    marks = [s for s in f.steps if s[0] != "guard"]
    for _, rel, line, _ in (marks[-1], *marks[:-1]):
        pack.around(rel, line)
    if f.obs is not None and f.obs.query is not None:
        q = f.obs.query
        pack.add(q.table_file, q.table_line, q.table_line + 10)
    for _, rel, line, _ in marks:
        _definitions(engine, pack, rel, line)
    for g in f.route.guards if f.route else ():
        pack.around(g["file"], g["line"])
    unknown = f.proof.get("unknown") or []
    if not any(s[0] == "source" for s in marks):        # không rõ dữ liệu từ đâu: xem nơi gọi
        for (rel, _, rel2, qual2), (line, _) in list(engine.edges.items()):
            if (rel2, qual2) == (f.rel, f.qual):
                pack.around(rel, line)
    src = next((s for s in marks if s[0] == "source"), None)
    head = [f"weakness: {NAMES[f.rule]} ({catalog.rule(f.rule)['cwe']})", f"flagged sink: {f.rel}:{f.line}"]
    if f.route:
        head.append(f"endpoint: {f.route.method} {f.route.path}")
    if src:
        head.append(f"possible source: {src[1]}:{src[2]}")
    if unknown:
        head.append("functions the scanner could not read: " + ", ".join(unknown))
    if f.obs is not None and f.obs.query is not None:
        head.append(f"table {f.obs.query.table} belongs to a user through column {f.obs.query.owner_col}")
    kinds = "\n".join(f"{k}: {KINDS[k]}" for k in fits(f.rule)) or "none"
    return f"<finding>\n{chr(10).join(head)}\n</finding>\n<fits>\n{kinds}\n</fits>\n{pack.text()}", pack.slices()
