"""Phần chung của các bộ chuyển cây tree-sitter sang IR."""
import json
import re

from ..ir import (MODULE, Bin, Bool, Call, Cmp, Concat, Cond, Const, Eval, Func, If, Jump, Module, Name, Node, Not, Other, Return, Seq)

_PRINTF = re.compile(r"%(?:(\d+)\$)?[-+ 0,#']*\d*(?:\.\d+)?([a-zA-Z%])")


class Builder:
    lang = ""
    skip: frozenset[str] = frozenset({"comment", "line_comment", "block_comment"})

    def __init__(self, path: str, src: bytes):
        self.src = src
        self.m = Module(path, self.lang)
        self.scope: list[str] = []
        self.cls: str | None = None
        self.func_stack: list[str] = []
        self.temp = 0

    # ---- tiện ích ----
    def text(self, n) -> str:
        return self.src[n.start_byte:n.end_byte].decode("utf-8", "replace")

    def mk(self, kind, n, *values):
        if isinstance(n, Node):         # bọc thêm một lớp quanh nút đã dựng: giữ nguyên vị trí
            return kind(n.line, n.a, n.b, *values)
        return kind(n.start_point[0] + 1, n.start_byte, n.end_byte, *values)

    def kids(self, n) -> list:
        return [c for c in n.named_children if c.type not in self.skip]

    def field(self, n, name):
        return n.child_by_field_name(name)

    def tmp(self) -> str:
        self.temp += 1
        return f"%t{self.temp}"

    # ---- điều phối ----
    def expr(self, n):
        if n is None:
            return None
        f = getattr(self, "e_" + n.type, None)
        if f:
            return f(n)
        kids = self.kids(n)
        if n.type == "ERROR":
            self.m.errors += 1
        return self.mk(Other, n, [self.expr(c) for c in kids])

    def stmt(self, n) -> list:
        f = getattr(self, "s_" + n.type, None)
        if f:
            return f(n) or []
        if n.type == "ERROR":
            self.m.errors += 1
            out = []
            for c in self.kids(n):
                out += self.stmt(c)
            return out
        return [self.mk(Eval, n, self.expr(n))]

    def block(self, n) -> list:
        """Danh sách câu lệnh trong một khối, hoặc một câu lệnh đơn đứng thay khối."""
        if n is None:
            return []
        if n.type in self.blocks:
            out = []
            for c in self.kids(n):
                out += self.stmt(c)
            return out
        return self.stmt(n)

    blocks: frozenset[str] = frozenset()

    # ---- hàm ----
    def add_func(self, n, name: str, params: list, make_body, kind="function", decorators=()) -> Func:
        qual = base = ".".join([*self.scope, name])
        i = 2
        while qual in self.m.funcs:
            qual, i = f"{base}#{i}", i + 1
        f = Func(qual, name, self.cls, params, [], n.start_point[0] + 1, n.end_point[0] + 1, n.start_byte, n.end_byte,
                 kind, list(decorators), self.func_stack[-1] if self.func_stack else None)
        self.m.funcs[qual] = f
        scope, cls = self.scope, self.cls
        self.scope, self.cls = [*scope, name], None
        self.func_stack.append(qual)
        f.body = make_body()
        self.func_stack.pop()
        self.scope, self.cls = scope, cls
        return f

    def run(self, root) -> Module:
        f = Func(MODULE, MODULE, None, [], [], 1, root.end_point[0] + 1, 0, len(self.src), "module")
        self.m.funcs[MODULE] = f
        f.body = self.block(root)
        self.m.loc = self.src.count(b"\n") + 1
        if root.has_error:
            self.m.errors = max(1, self.m.errors)
        return self.m

    # ---- mảnh ghép dùng lại ----
    def plus(self, n, left, right):
        parts = []
        for side in (left, right):
            if isinstance(side, Concat) and side.style == "+":
                parts += side.parts
            else:
                parts.append(side)
        return self.mk(Concat, n, parts, "+")

    def binary(self, n, op: str, left, right, plus="+"):
        if op == plus:
            return self.plus(n, left, right)
        if op in ("&&", "and", "||", "or", "??", "?:"):
            return self.mk(Bool, n, "and" if op in ("&&", "and") else "or", [left, right])
        if op in ("==", "===", "!=", "!==", "<>", "<", ">", "<=", ">=", "in", "not in", "is", "is not", "instanceof"):
            op = {"===": "==", "!==": "!=", "<>": "!="}.get(op, op)
            return self.mk(Cmp, n, op, left, right)
        return self.mk(Bin, n, op, left, right)

    def first_kid(self, n):
        kids = self.kids(n)
        return self.expr(kids[0]) if kids else self.mk(Const, n, None)

    # các nút giống nhau ở mọi ngôn ngữ
    e_parenthesized_expression = first_kid
    e_await_expression = first_kid

    def e_identifier(self, n):
        return self.mk(Name, n, self.text(n))

    def e_true(self, n):
        return self.mk(Const, n, True)

    def e_false(self, n):
        return self.mk(Const, n, False)

    def number(self, n):
        t = self.text(n).replace("_", "").rstrip("lLfFdDmMuUnN")
        try:
            return self.mk(Const, n, int(t, 0) if t[:1].isdigit() and not any(c in t for c in ".eE") or t[:2].lower() == "0x"
                           else float(t))
        except ValueError:
            return self.mk(Const, n, 0)

    def s_comment(self, n):
        return []

    def s_empty_statement(self, n):
        return []

    def s_return_statement(self, n):
        kids = self.kids(n)
        return [self.mk(Return, n, self.expr(kids[0]) if kids else None)]

    def s_break_statement(self, n):
        return [self.mk(Jump, n)]

    s_continue_statement = s_break_statement

    def negate(self, n):
        return self.mk(Not, n, self.first_kid(n))

    def seq(self, n, kind="list"):
        return self.mk(Seq, n, [self.expr(c) for c in self.kids(n)], kind)

    def call(self, n, name: str, *args):
        """Lời gọi tới một hàm theo tên, dùng khi quy một cú pháp riêng về dạng chung."""
        return self.mk(Call, n, self.mk(Name, n, name), list(args), {}, "")

    def unescape(self, text: str) -> str:
        if "\\" not in text:
            return text
        try:
            return json.loads('"' + re.sub(r"\\(['$0])", r"\1", text).replace("\n", "\\n").replace("\t", "\\t") + '"')
        except ValueError:
            return text

    def printf(self, n, fmt, args: list):
        """String.format, sprintf: mỗi chỗ %s là một đoạn chèn vào chuỗi, %d chỉ nhận số."""
        if not isinstance(fmt, Const) or not isinstance(fmt.value, str):
            return self.mk(Other, n, [fmt, *args])
        parts, last, i = [], 0, 0
        for m in _PRINTF.finditer(fmt.value):
            parts.append(self.mk(Const, fmt, fmt.value[last:m.start()]))
            last = m.end()
            kind = m.group(2)
            if kind in "%n":
                parts.append(self.mk(Const, fmt, "%" if kind == "%" else "\n"))
                continue
            at = int(m.group(1)) - 1 if m.group(1) else i
            i += not m.group(1)
            if at < len(args):
                parts.append(args[at] if kind in "sSvc" else self.call(args[at], "%num", args[at]))
        parts.append(self.mk(Const, fmt, fmt.value[last:]))
        return self.mk(Concat, n, parts, "sprintf")

    def among(self, n, subject, tests: list):
        if len(tests) == 1:
            return self.mk(Cmp, n, "==", subject, tests[0])
        return self.mk(Cmp, n, "in", subject, self.mk(Seq, n, tests, "list"))

    def cases(self, n, subject, arms: list) -> list:
        """switch thành chuỗi if. arms: [(danh sách giá trị, hoặc None nếu là default; các câu lệnh)]"""
        merged, waiting = [], []
        for tests, body in arms:
            if tests is not None and not body:      # case "a": case "b": dùng chung thân
                waiting += tests
                continue
            merged.append((None if tests is None else waiting + tests, [x for x in body if not isinstance(x, Jump)]))
            waiting = []
        orelse = next((body for tests, body in merged if tests is None), [])
        for tests, body in reversed(merged):
            if tests:
                orelse = [self.mk(If, n, self.among(n, subject, tests), body, orelse)]
        return orelse

    def choose(self, n, subject, arms: list):
        """switch dùng như biểu thức. arms: [(danh sách giá trị hoặc None, biểu thức)]"""
        out = next((v for tests, v in arms if tests is None), None) or self.mk(Const, n, None)
        for tests, v in reversed(arms):
            if tests:
                out = self.mk(Cond, n, self.among(n, subject, tests), v, out)
        return out
