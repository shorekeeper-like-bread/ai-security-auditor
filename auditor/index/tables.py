"""Tìm bảng dữ liệu và cột chủ sở hữu từ SQL, Django, SQLAlchemy, Sequelize, Mongoose, Prisma, JPA, EF."""
import re
from dataclasses import dataclass, field

from . import ir

STRONG = {"user_id", "owner_id", "customer_id", "account_id", "user", "owner", "customer", "account"}
WEAK = {"created_by", "author_id", "member_id", "author", "creator_id", "employee_id", "patient_id", "client_id", "tenant_id",
        "profile_id", "seller_id", "buyer_id"}
_CREATE = re.compile(r"create\s+table\s+(?:if\s+not\s+exists\s+)?([\w.\"`\[\]]+)\s*\(", re.I)
_MIGRATION = re.compile(r"Schema::create\(\s*['\"](\w+)['\"]")
_PRISMA = re.compile(r"^model\s+(\w+)\s*\{(.*?)^\}", re.S | re.M)


@dataclass(slots=True)
class Table:
    name: str
    columns: set[str] = field(default_factory=set)
    file: str = ""
    line: int = 0

    @property
    def owner(self) -> str | None:
        return next((c for c in sorted(self.columns) if snake(c) in STRONG), None) or next(
            (c for c in sorted(self.columns) if snake(c) in WEAK), None)


def snake(name: str) -> str:
    return re.sub(r"(?<=[a-z0-9])([A-Z])", r"_\1", name).lower()


def is_owner(col: str) -> bool:
    return snake(col) in STRONG | WEAK


def clean(name: str) -> str:
    return name.strip("\"`[]").rsplit(".", 1)[-1].strip("\"`[]")


def singular(name: str) -> str:
    n = snake(clean(name))
    if n.endswith("ies"):
        return n[:-3] + "y"
    return n[:-2] if n.endswith(("sses", "xes", "ches", "shes")) else n[:-1] if n.endswith("s") and not n.endswith("ss") else n


def _body(text: str, start: int) -> str:
    depth, i = 1, start
    while i < len(text) and depth:
        depth += (text[i] == "(") - (text[i] == ")")
        i += 1
    return text[start:i - 1]


def _from_sql(text: str, rel: str, line0: int, out: dict) -> None:
    for m in _CREATE.finditer(text):
        body = re.sub(r"--[^\n]*|\([^()]*\)", " ", _body(text, m.end()))
        cols = set()
        for item in body.split(","):
            word = re.match(r"\s*[\"`\[]?(\w+)", item)
            if word and word.group(1).lower() not in ("primary", "foreign", "constraint", "unique", "check", "key", "index"):
                cols.add(word.group(1))
        _add(out, clean(m.group(1)), cols, rel, line0 + text.count("\n", 0, m.start()))


def _add(out, name, cols, rel, line):
    t = out.setdefault(singular(name), Table(clean(name), set(), rel, line))
    t.columns |= cols


def collect(files) -> dict[str, Table]:
    out: dict[str, Table] = {}
    files = list(files)
    sets = {x for f in files if f.lang == "csharp" for x in re.findall(r"\bDbSet<(\w+)>", f.text)}      # các lớp là bảng của EF
    for f in files:
        if f.lang is None:
            if f.rel.endswith(".sql"):
                _from_sql(f.text, f.rel, 1, out)
            elif f.rel.endswith(".prisma"):
                for m in _PRISMA.finditer(f.text):
                    _add(out, m.group(1), set(re.findall(r"^\s+(\w+)\s+\w", m.group(2), re.M)), f.rel,
                         f.text.count("\n", 0, m.start()) + 1)
            continue
        if f.module is None:
            continue
        low = f.text.lower()
        if f.lang == "php":
            for m in _MIGRATION.finditer(f.text):
                body = f.text[m.end():f.text.find("});", m.end()) + 1 or None]
                _add(out, m.group(1), set(re.findall(r"\$table->\w+\(\s*['\"](\w+)['\"]", body)), f.rel, f.text.count("\n", 0, m.start()) + 1)
        if "create table" in low:
            for fn in f.module.funcs.values():
                for n in ir.walk(fn.body):
                    if isinstance(n, ir.Const) and isinstance(n.value, str) and "create table" in n.value.lower():
                        _from_sql(n.value, f.rel, n.line, out)
        for c in f.module.classes.values():
            _from_class(c, f, out, sets if f.lang == "csharp" else frozenset())
        if "sequelize" in low or "schema" in low:
            _from_calls(f, out)
    return out


_COLUMN = re.compile(r"(^|\.)(Column|mapped_column|relationship|\w+Field|ForeignKey|OneToOneField)$")


def _from_class(c, f, out, sets=frozenset()) -> None:
    cols = set()
    for name, v in c.attrs.items():
        fn = v.func if isinstance(v, ir.Call) else None
        dotted = fn.name if isinstance(fn, ir.Attr) else fn.id if isinstance(fn, ir.Name) else ""
        if _COLUMN.search(dotted):
            cols.add(name)
            if dotted == "ForeignKey" and "models" in f.text:
                cols.add(name + "_id")
    entity = c.name in sets or any(isinstance(d, ir.Call) and isinstance(d.func, ir.Name) and d.func.id in ("Entity", "Table")
                                   for d in c.decorators)
    if entity or cols:
        body = "\n".join(f.lines[c.line - 1:c.end_line])
        cols |= set(re.findall(r"(?:private|public|protected|readonly)\s+[\w<>\[\]?.]+\s+(\w+)\s*(?:;|=|\{)", body))
        cols |= set(re.findall(r"^\s+(\w+)[?!]?\s*:\s*[\w<>\[\]|. ]+;", body, re.M)) if entity else set()
        name = c.attrs.get("__tablename__")
        _add(out, c.name, cols, f.rel, c.line)
        if isinstance(name, ir.Const) and isinstance(name.value, str):
            _add(out, name.value, cols, f.rel, c.line)


def _keys(node) -> set[str]:
    return {k for k, _ in node.items if isinstance(k, str)} if isinstance(node, ir.Map) else set()


def _from_calls(f, out) -> None:
    """sequelize.define('order', {...}), Order.init({...}), new Schema({...}) + mongoose.model('Order', schema)."""
    schemas: dict[str, set[str]] = {}
    for fn in f.module.funcs.values():
        for n in ir.walk(fn.body):
            if isinstance(n, ir.Assign) and isinstance(n.target, ir.Name) and isinstance(n.value, ir.Call) and n.value.args:
                g = n.value.func
                if (g.id if isinstance(g, ir.Name) else g.name if isinstance(g, ir.Attr) else "") == "Schema":
                    schemas[n.target.id] = _keys(n.value.args[0])
            if not isinstance(n, ir.Call) or not isinstance(n.func, ir.Attr) or not n.args:
                continue
            first = n.args[0]
            if n.func.name in ("define", "model") and len(n.args) > 1 and isinstance(first, ir.Const):
                second = n.args[1]
                cols = _keys(second) or schemas.get(second.id if isinstance(second, ir.Name) else "", set())
                if cols:
                    _add(out, str(first.value), cols, f.rel, n.line)
            elif n.func.name == "init" and isinstance(n.func.obj, ir.Name) and _keys(first):
                _add(out, n.func.obj.id, _keys(first), f.rel, n.line)
