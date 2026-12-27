"""Phần chung của Java và C#: khai báo có kiểu, lớp, hàm tạo, equals."""
from ..ir import Assign, Bin, ClassRef, Cls, Cmp, Concat, Cond, Const, Eval, If, Lambda, Let, Loop, Name, Not, Param, Raise, Return
from .base import Builder

NUMERIC = {"int", "long", "short", "byte", "double", "float", "decimal", "bool", "boolean", "uint", "ulong", "ushort", "Integer", "Long",
           "Short", "Byte", "Double", "Float", "Boolean", "BigDecimal", "BigInteger", "UUID", "Guid", "DateTime", "DateOnly", "LocalDate",
           "LocalDateTime", "Instant", "Int32", "Int64", "integer"}


class Typed(Builder):
    # ---- khai báo ----
    def typed(self, n, text: str):
        """Trường chưa gán giá trị: chỉ biết kiểu, bộ phân tích sẽ tìm lớp tương ứng."""
        return self.call(n, "%typed", self.mk(Const, n, text))

    def declare(self, at, name, kind: str, value):
        if value is None:
            value = self.mk(Const, at, None)
        elif kind.rstrip("?") in NUMERIC and not isinstance(value, Const):
            value = self.call(value, "%num", value)
        return self.mk(Assign, at, self.mk(Name, name, self.text(name)), value, False)

    # ---- lớp ----
    def klass(self, n) -> list:
        node = self.field(n, "name")
        name = self.text(node)
        c = Cls(".".join([*self.scope, name]), name, self.bases(n), n.start_point[0] + 1, n.end_point[0] + 1, decorators=self.marks(n))
        self.m.classes[c.qual] = c
        scope, outer = self.scope, self.cls
        self.scope, self.cls = [*scope, name], c.qual
        for p in self.header(n):
            c.attrs[p.name] = self.typed(n, p.ann)
        out = []
        for m in self.kids(self.field(n, "body")) if self.field(n, "body") else []:
            f = getattr(self, "m_" + m.type, None)
            if f:
                out += f(m, c) or []
        self.scope, self.cls = scope, outer
        return [*out, self.mk(Assign, node, self.mk(Name, node, name), self.mk(ClassRef, n, c.qual), False)]

    def method(self, n, name: str, body, c: Cls):
        if body is None:        # hàm trừu tượng, hàm của interface: thân nằm ở lớp cài đặt
            return
        params = self.params(n)

        def make():
            if body.type in self.blocks:
                return self.block(body)
            value = self.first_kid(body)
            return [self.mk(Eval if name == "constructor" else Return, body, value)]
        f = self.add_func(n, name, params, make, "method", self.marks(n))
        old = c.methods.get(name)
        if old is None or name == "constructor" and len(params) > len(self.m.funcs[old].params):
            c.methods[name] = f.qual                # nhiều hàm tạo: lấy cái nhận nhiều phụ thuộc nhất
            if name == "constructor":
                c.ctor_params = params

    def lambda_(self, n):
        node, body = self.field(n, "parameters"), self.field(n, "body")
        kids = self.kids(node) if node is not None else []
        if node is not None and node.type in ("identifier", "implicit_parameter"):
            params = [Param(self.text(node))]
        elif kids and all(k.type == "identifier" for k in kids):
            params = [Param(self.text(k)) for k in kids]
        else:
            params = self.params(n)

        def make():
            return self.block(body) if body.type in self.blocks else [self.mk(Return, body, self.expr(body))]
        f = self.add_func(n, f"hàm@{n.start_point[0] + 1}", params, make, "lambda")
        return self.mk(Lambda, n, f.qual)

    e_lambda_expression = lambda_

    def s_interface_declaration(self, n):
        out = self.klass(n)
        self.m.classes[".".join([*self.scope, self.text(self.field(n, "name"))])].bases.insert(0, "%interface")
        return out

    def m_nested(self, n, c):
        return self.stmt(n)

    m_class_declaration = m_record_declaration = m_enum_declaration = m_interface_declaration = m_struct_declaration = m_nested

    def header(self, n) -> list:
        return []

    # ---- câu lệnh giống nhau ----
    def s_expression_statement(self, n):
        kids = self.kids(n)
        if not kids:
            return []
        if kids[0].type == "assignment_expression":
            return [self.assign(kids[0], Assign)]
        return [self.mk(Eval, kids[0], self.expr(kids[0]))]

    def assign(self, n, kind):
        left, right = self.expr(self.field(n, "left")), self.expr(self.field(n, "right"))
        op = self.text(self.field(n, "operator"))
        value = right if op == "=" else self.binary(n, op[:-1], left, right)
        return self.mk(Assign, n, left, value, op != "=") if kind is Assign else self.mk(Let, n, left, value)

    def e_assignment_expression(self, n):
        return self.assign(n, Let)

    def s_if_statement(self, n):
        return [self.mk(If, n, self.expr(self.field(n, "condition")), self.block(self.field(n, "consequence")),
                        self.block(self.field(n, "alternative")))]

    def s_while_statement(self, n):
        return [self.mk(Loop, n, None, None, self.expr(self.field(n, "condition")), self.block(self.field(n, "body")))]

    s_do_statement = s_while_statement

    def loop(self, n, init):
        body, step = self.block(self.field(n, "body")), self.field(n, "update")
        if step is not None:
            body.append(self.mk(Eval, step, self.expr(step)))
        cond = self.field(n, "condition")
        return [*(self.stmt(init) if init is not None else []),
                self.mk(Loop, n, None, None, self.expr(cond) if cond is not None else None, body)]

    def s_throw_statement(self, n):
        kids = self.kids(n)
        return [self.mk(Raise, n, self.expr(kids[0]) if kids else None)]

    e_throw_expression = lambda self, n: self.call(n, "%throw")

    def s_labeled_statement(self, n):
        return self.stmt(self.kids(n)[-1])

    # ---- biểu thức giống nhau ----
    def e_conditional_expression(self, n):
        return self.mk(Cond, n, self.expr(self.field(n, "condition")), self.expr(self.field(n, "consequence")),
                       self.expr(self.field(n, "alternative")))

    e_ternary_expression = e_conditional_expression

    def e_binary_expression(self, n):
        return self.binary(n, self.text(self.field(n, "operator")), self.expr(self.field(n, "left")), self.expr(self.field(n, "right")))

    def unary(self, n):
        op, arg = self.text(n.children[0]), self.first_kid(n)
        if op == "!":
            return self.mk(Not, n, arg)
        if op == "-" and isinstance(arg, Const) and isinstance(arg.value, (int, float)):
            return self.mk(Const, n, -arg.value)
        return self.mk(Bin, n, "u" + op, arg, arg) if op in ("-", "+", "~", "++", "--") else arg

    def e_null_literal(self, n):
        return self.mk(Const, n, None)

    def e_this(self, n):
        return self.mk(Name, n, "this")

    e_super = e_this

    def equals(self, n, name: str, obj, args: list):
        """a.equals(b) và Objects.equals(a, b) là phép so sánh ==."""
        pair = [*([obj] if len(args) == 1 else []), *args[:2]]
        return self.mk(Cmp, n, "==", *pair) if len(pair) == 2 else self.mk(Concat, n, args, "+")

    def nothing(self, n):
        return []

    def e_nothing(self, n):
        return self.mk(Const, n, None)
