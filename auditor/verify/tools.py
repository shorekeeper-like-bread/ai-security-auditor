"""Công cụ chỉ đọc mà AI được gọi. Chỉ nhìn thấy file đã lập chỉ mục, mọi kết quả đều đã che khóa."""
from ..index import ir
from ..scan import catalog
from .context_pack import func_at, render


def _spec(name: str, text: str, **props) -> dict:
    return {"name": name, "description": text, "parameters": {
        "type": "object", "additionalProperties": False, "required": list(props),
        "properties": {k: {"type": v, "description": d} for k, (v, d) in props.items()}}}


SPECS = [
    _spec("read_code_slice", "Read up to 120 lines of one indexed file. Use it when a line you need is not shown yet.",
          file=("string", "path exactly as shown in the code tags"), start_line=("integer", "first line"), end_line=("integer", "last line")),
    _spec("find_definition", "Show the body of a function, method or constant in this project. Use it first for every function the value "
          "passes through whose body is not shown.", symbol=("string", "name, for example clean_name")),
    _spec("find_callers", "List the places that call a function.", symbol=("string", "function name")),
    _spec("find_callees", "List the functions that a function calls.", symbol=("string", "function name")),
    _spec("inspect_middleware_and_auth", "Show the login and permission checks that run before an endpoint.", route=("string", "endpoint path, for example /orders/<id>")),
    _spec("check_sanitizers_and_validators", "List checks, casts and escaping calls found in one file, with line numbers.", path=("string", "file path")),
]


class Tools:
    def __init__(self, engine, max_lines: int):
        self.e, self.p, self.left = engine, engine.p, max_lines
        self.sent: list[dict] = []

    def run(self, name: str, args: dict | None) -> str:
        fn = getattr(self, "t_" + name, None)
        if fn is None:
            return f"error: there is no tool named {name}"
        try:
            return fn(**args)
        except TypeError:
            return f"error: wrong arguments for {name}"

    def show(self, rel: str, start: int, end: int) -> str:
        f = self.p.files.get(rel)
        if f is None:
            return f"error: {rel} is not an indexed file"
        start, end = max(1, int(start)), min(int(end), len(f.lines), int(start) + 119)
        end = min(end, start + self.left - 1)
        if end < start:
            return "error: line limit reached, answer with what you have"
        self.left -= end - start + 1
        self.sent.append({"file": rel, "start": start, "end": end})
        return render(self.p, rel, start, end)

    def funcs(self, symbol: str) -> list:
        want = symbol.replace("()", "").strip().split(".")[-1]
        return [(f, fn) for f in self.p.code for fn in f.module.funcs.values() if fn.name == want and fn.kind != "module"]

    def t_read_code_slice(self, file: str, start_line: int, end_line: int) -> str:
        return self.show(file, start_line, end_line)

    def t_find_definition(self, symbol: str) -> str:
        hits = self.funcs(symbol)
        if hits:
            return "\n".join(self.show(f.rel, fn.line, fn.end_line) for f, fn in hits[:3])
        want = symbol.replace("()", "").strip().split(".")[-1]
        for f in self.p.code:
            for n in f.module.funcs[ir.MODULE].body:
                if isinstance(n, ir.Assign) and isinstance(n.target, ir.Name) and n.target.id == want:
                    return self.show(f.rel, n.line, n.line + 12)
        return f"{symbol} is not defined in this project (library function)"

    def t_find_callers(self, symbol: str) -> str:
        want = {(f.rel, fn.qual) for f, fn in self.funcs(symbol)}
        out = [f"{rel}:{line} in {qual}: {self.line(rel, line)}" for (rel, qual, rel2, qual2), (line, _) in self.e.edges.items() if (rel2, qual2) in want]
        return "\n".join(out[:20]) or "no callers found"

    def t_find_callees(self, symbol: str) -> str:
        want = {(f.rel, fn.qual) for f, fn in self.funcs(symbol)}
        out = [f"{qual2} ({rel2 or 'library'}), called at {rel}:{line}" for (rel, qual, rel2, qual2), (line, _) in self.e.edges.items() if (rel, qual) in want]
        return "\n".join(out[:30]) or "no calls found"

    def t_inspect_middleware_and_auth(self, route: str) -> str:
        out = []
        for r in self.e.routes:
            if r.path == route or route in (r.path, r.qual, f"{r.method} {r.path}"):
                out.append(f"{r.method} {r.path} -> {r.qual} in {r.rel}: " + (", ".join(
                    f"{g['name']} ({'login check' if g['auth'] else 'not a login check'}, {g['file']}:{g['line']})" for g in r.guards) or "no guards"))
        return "\n".join(out[:10]) or "no such endpoint. Known endpoints: " + ", ".join(sorted({r.path for r in self.e.routes})[:30])

    def t_check_sanitizers_and_validators(self, path: str) -> str:
        f = self.p.files.get(path)
        if f is None or not f.module:
            return f"error: {path} is not an indexed code file"
        lang, out = catalog.language(f.lang), []
        for fn in f.module.funcs.values():
            for n in ir.walk(fn.body):
                if isinstance(n, ir.Call):
                    name = self.p.source(path, n.func)
                    if lang.clean(name) or name.split(".")[-1] in ("startswith", "startsWith", "includes", "fullmatch", "match", "test", "is_relative_to"):
                        out.append((n.line, self.line(path, n.line)))
                elif isinstance(n, ir.Cmp) and n.op in ("in", "not in"):
                    out.append((n.line, self.line(path, n.line)))
        return "\n".join(f"{path}:{n}: {code}" for n, code in sorted(set(out))[:30]) or "none found"

    def line(self, rel: str, no: int) -> str:
        from ..scan.secret_rules import redact
        self.sent.append({"file": rel, "start": no, "end": no})
        return redact(self.p.line(rel, no))[:300]


def body_of(p, name: str) -> str:
    """Thân các hàm trùng tên trong dự án, để kiểm lời AI nói về hàm tự viết."""
    return "\n".join("\n".join(f.lines[fn.line - 1:fn.end_line]) for f in p.code for fn in f.module.funcs.values() if fn.name == name and fn.kind != "module")


def on_path(p, steps, rel: str, line: int) -> bool:
    """Dòng này có nằm trong một hàm mà dữ liệu đi qua không."""
    f = p.files.get(rel)
    here = func_at(f, line) if f else None
    for _, srel, sline, _ in steps:
        if srel == rel and (here is None or here is func_at(f, sline) or here.line <= sline <= here.end_line):
            return True
    return False
