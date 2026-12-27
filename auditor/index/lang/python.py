"""Python: cây tree-sitter sang IR."""
import ast
import re

from ..ir import (Assign, Attr, Call, ClassRef, Cls, Comp, Concat, Cond, Const, Eval, If, Index, Lambda, Let, Loop, Map,
                  Name, Other, Param, Raise, Return, Seq, Star, Try, With)
from .base import Builder

_PERCENT = re.compile(r"%(?:\((\w+)\))?[#0\- +]*(?:\*|\d+)?(?:\.(?:\*|\d+))?[hlL]?([diouxXeEfFgGcrsa%])")
_BRACE = re.compile(r"\{\{|\}\}|\{([^{}!:]*)(?:![rsa])?(?::[^{}]*)?\}")


class Python(Builder):
    lang = "python"
    blocks = frozenset({"module", "block"})

    # ---- câu lệnh ----
    def s_expression_statement(self, n):
        out = []
        for c in self.kids(n):
            if c.type == "assignment":
                out += self.assignment(c)
            elif c.type == "augmented_assignment":
                left, right = self.expr(self.field(c, "left")), self.expr(self.field(c, "right"))
                op = self.text(self.field(c, "operator"))[:-1]
                out.append(self.mk(Assign, c, left, self.binary(c, op, left, right), True))
            else:
                out.append(self.mk(Eval, c, self.expr(c)))
        return out

    def assignment(self, n):
        right = self.field(n, "right")
        if right is None:
            return []
        if right.type == "assignment":
            inner = self.assignment(right)
            return [*inner, self.mk(Assign, n, self.expr(self.field(n, "left")), inner[-1].target, False)]
        return [self.mk(Assign, n, self.expr(self.field(n, "left")), self.expr(right), False)]

    def s_raise_statement(self, n):
        return [self.mk(Raise, n, self.first_kid(n) if self.kids(n) else None)]

    def s_if_statement(self, n):
        rest = [c for c in n.children_by_field_name("alternative")]
        orelse = []
        for alt in reversed(rest):
            if alt.type == "else_clause":
                orelse = self.block(self.field(alt, "body"))
            else:
                orelse = [self.mk(If, alt, self.expr(self.field(alt, "condition")),
                                  self.block(self.field(alt, "consequence")), orelse)]
        return [self.mk(If, n, self.expr(self.field(n, "condition")), self.block(self.field(n, "consequence")), orelse)]

    def s_for_statement(self, n):
        alt = self.field(n, "alternative")
        tail = self.block(self.field(alt, "body")) if alt else []
        return [self.mk(Loop, n, self.expr(self.field(n, "left")), self.expr(self.field(n, "right")), None,
                        self.block(self.field(n, "body"))), *tail]

    def s_while_statement(self, n):
        return [self.mk(Loop, n, None, None, self.expr(self.field(n, "condition")), self.block(self.field(n, "body")))]

    def s_try_statement(self, n):
        handlers, final, tail = [], [], []
        for c in self.kids(n):
            if c.type in ("except_clause", "except_group_clause"):
                body = [k for k in self.kids(c) if k.type == "block"]
                handlers.append(self.block(body[0]) if body else [])
            elif c.type == "finally_clause":
                final = self.block(self.kids(c)[-1])
            elif c.type == "else_clause":
                tail = self.block(self.field(c, "body"))
        return [self.mk(Try, n, [*self.block(self.field(n, "body")), *tail], handlers, final)]

    def s_with_statement(self, n):
        items = []
        for clause in self.kids(n):
            if clause.type == "with_clause":
                for item in self.kids(clause):
                    value = self.field(item, "value") or self.kids(item)[0]
                    if value.type == "as_pattern":
                        kids = self.kids(value)
                        target = self.field(value, "alias")
                        items.append((self.expr(kids[0]), self.expr(self.kids(target)[0]) if target else None))
                    else:
                        items.append((self.expr(value), None))
        return [self.mk(With, n, items, self.block(self.field(n, "body")))]

    def s_match_statement(self, n):
        out = [self.mk(Eval, n, self.expr(self.field(n, "subject")))]
        cases = self.kids(self.field(n, "body"))
        orelse = []
        for c in reversed(cases):
            orelse = [self.mk(If, c, self.mk(Other, c, []), self.block(self.field(c, "consequence")), orelse)]
        return out + orelse

    def s_pass_statement(self, n):
        return []

    s_global_statement = s_nonlocal_statement = s_future_import_statement = s_pass_statement

    def s_import_statement(self, n):
        for c in n.children_by_field_name("name"):
            if c.type == "aliased_import":
                self.m.imports[self.text(self.field(c, "alias"))] = (self.text(self.field(c, "name")), None)
            else:
                dotted = self.text(c)
                self.m.imports[dotted.split(".")[0]] = (dotted.split(".")[0], None)
                self.m.imports["import:" + dotted] = (dotted, None)

    def s_import_from_statement(self, n):
        module = self.text(self.field(n, "module_name"))
        for c in n.children_by_field_name("name"):
            if c.type == "aliased_import":
                self.m.imports[self.text(self.field(c, "alias"))] = (module, self.text(self.field(c, "name")))
            else:
                self.m.imports[self.text(c)] = (module, self.text(c))
        if any(c.type == "wildcard_import" for c in n.children):
            self.m.stars.append(module)

    def s_decorated_definition(self, n):
        decorators = [self.expr(self.kids(c)[0]) for c in n.children if c.type == "decorator" and self.kids(c)]
        d = self.field(n, "definition")
        return self.function(d, decorators) if d.type == "function_definition" else self.klass(d, decorators)

    def s_function_definition(self, n):
        return self.function(n, [])

    def s_class_definition(self, n):
        return self.klass(n, [])

    def function(self, n, decorators):
        name = self.text(self.field(n, "name"))
        f = self.add_func(n, name, self.params(self.field(n, "parameters")), lambda: self.block(self.field(n, "body")),
                          "method" if self.cls else "function", decorators)
        node = self.field(n, "name")
        return [self.mk(Assign, node, self.mk(Name, node, name), self.mk(Lambda, node, f.qual), False)]

    def params(self, n) -> list[Param]:
        out = []
        for c in self.kids(n) if n else []:
            star = False
            node, default, ann = c, None, None
            if c.type in ("default_parameter", "typed_default_parameter"):
                node, default, ann = self.field(c, "name"), self.expr(self.field(c, "value")), self.field(c, "type")
            elif c.type == "typed_parameter":
                node, ann = self.kids(c)[0], self.field(c, "type")
            if node.type in ("list_splat_pattern", "dictionary_splat_pattern"):
                star, node = True, self.kids(node)[0]
            if node.type != "identifier":
                continue
            text = self.text(ann) if ann else ""
            out.append(Param(self.text(node), default, text, self.expr(ann) if "(" in text else None, [], star))
        return out

    def klass(self, n, decorators):
        name = self.text(self.field(n, "name"))
        sup = self.field(n, "superclasses")
        cls = Cls(".".join([*self.scope, name]), name,
                  [self.text(c) for c in self.kids(sup) if c.type != "keyword_argument"] if sup else [],
                  n.start_point[0] + 1, n.end_point[0] + 1, decorators=decorators)
        self.m.classes[cls.qual] = cls
        scope, outer = self.scope, self.cls
        self.scope, self.cls = [*scope, name], cls.qual
        for c in self.kids(self.field(n, "body")):
            for s in self.stmt(c):
                if isinstance(s, Assign) and isinstance(s.target, Name):
                    if isinstance(s.value, Lambda):
                        cls.methods[s.target.id] = s.value.func
                    else:
                        cls.attrs[s.target.id] = s.value
        self.scope, self.cls = scope, outer
        node = self.field(n, "name")
        return [self.mk(Assign, node, self.mk(Name, node, name), self.mk(ClassRef, node, cls.qual), False)]

    # ---- biểu thức ----
    def e_none(self, n):
        return self.mk(Const, n, None)

    def e_integer(self, n):
        return self.number(n)

    e_float = e_integer

    def e_string(self, n):
        kids = n.named_children
        prefix = self.text(kids[0]).rstrip("'\"").lower() if kids else ""
        if not any(c.type == "interpolation" for c in kids):
            return self.mk(Const, n, self.literal(self.text(n), prefix))
        parts = []
        for c in kids:
            if c.type == "string_content":
                raw = self.text(c).replace("{{", "{").replace("}}", "}")
                parts.append(self.mk(Const, c, raw if "r" in prefix else self.unescape(raw)))
            elif c.type == "interpolation":
                parts.append(self.expr(self.field(c, "expression") or self.kids(c)[0]))
        return self.mk(Concat, n, parts, "f")

    @staticmethod
    def unescape(raw: str) -> str:
        if "\\" not in raw:
            return raw
        try:
            return ast.literal_eval('"""' + raw.replace('"', '\\"') + '"""')
        except (ValueError, SyntaxError):
            return raw

    @staticmethod
    def literal(src: str, prefix: str) -> str:
        try:
            v = ast.literal_eval(src.lstrip("fF") if prefix == "f" else src)
            return v.decode("latin-1") if isinstance(v, bytes) else v
        except (ValueError, SyntaxError):
            return src.strip("rRbBuUfF").strip("'\"")

    def e_concatenated_string(self, n):
        parts = [self.expr(c) for c in self.kids(n)]
        if all(isinstance(p, Const) for p in parts):
            return self.mk(Const, n, "".join(str(p.value) for p in parts))
        flat = []
        for p in parts:
            flat += p.parts if isinstance(p, Concat) else [p]
        return self.mk(Concat, n, flat, "f")

    def e_attribute(self, n):
        return self.mk(Attr, n, self.expr(self.field(n, "object")), self.text(self.field(n, "attribute")))

    def e_subscript(self, n):
        keys = n.children_by_field_name("subscript")
        key = self.expr(keys[0]) if len(keys) == 1 else self.mk(Seq, n, [self.expr(k) for k in keys], "tuple")
        return self.mk(Index, n, self.expr(self.field(n, "value")), key)

    def e_call(self, n):
        func, a = self.expr(self.field(n, "function")), self.field(n, "arguments")
        args, kwargs = [], {}
        if a.type == "generator_expression":
            args.append(self.expr(a))
        else:
            for c in self.kids(a):
                if c.type == "keyword_argument":
                    kwargs[self.text(self.field(c, "name"))] = self.expr(self.field(c, "value"))
                elif c.type in ("list_splat", "dictionary_splat"):
                    args.append(self.mk(Star, c, self.first_kid(c)))
                else:
                    args.append(self.expr(c))
        if isinstance(func, Attr) and func.name == "format" and isinstance(func.obj, Const) and isinstance(
            func.obj.value, str
        ):
            return self.mk(Concat, n, self.braces(func.obj, args, kwargs), "format")
        return self.mk(Call, n, func, args, kwargs, "")

    def braces(self, lit: Const, args, kwargs):
        parts, pos, auto = [], 0, 0
        for m in _BRACE.finditer(lit.value):
            if m.group(1) is None:
                continue
            parts.append(Const(lit.line, lit.a, lit.b, lit.value[pos:m.start()].replace("{{", "{").replace("}}", "}")))
            pos = m.end()
            key = re.split(r"[.\[]", m.group(1))[0]
            if key == "":
                key, auto = str(auto), auto + 1
            value = kwargs.get(key) if not key.isdigit() else args[int(key)] if int(key) < len(args) else None
            parts.append(value if value is not None else Other(lit.line, lit.a, lit.b, [*args, *kwargs.values()]))
        parts.append(Const(lit.line, lit.a, lit.b, lit.value[pos:].replace("{{", "{").replace("}}", "}")))
        return [p for p in parts if not (isinstance(p, Const) and p.value == "")]

    def e_binary_operator(self, n):
        op = self.text(self.field(n, "operator"))
        left, right = self.expr(self.field(n, "left")), self.expr(self.field(n, "right"))
        if op == "%" and isinstance(left, Const) and isinstance(left.value, str):
            return self.mk(Concat, n, self.percent(left, right), "%")
        return self.binary(n, op, left, right)

    def percent(self, lit: Const, right):
        values = list(right.items) if isinstance(right, Seq) and right.kind == "tuple" else [right]
        named = {k: v for k, v in right.items if isinstance(k, str)} if isinstance(right, Map) else {}
        parts, pos, i = [], 0, 0
        for m in _PERCENT.finditer(lit.value):
            if m.group(2) == "%":
                continue
            parts.append(Const(lit.line, lit.a, lit.b, lit.value[pos:m.start()].replace("%%", "%")))
            pos = m.end()
            value = named.get(m.group(1)) if m.group(1) else values[i] if i < len(values) else None
            i += 1
            if m.group(2) in "diouxXeEfFgG" and value is not None:
                value = Call(value.line, value.a, value.b, Name(value.line, value.a, value.b, "int"), [value], {}, "")
            parts.append(value if value is not None else right)
        parts.append(Const(lit.line, lit.a, lit.b, lit.value[pos:].replace("%%", "%")))
        return [p for p in parts if not (isinstance(p, Const) and p.value == "")]

    def e_boolean_operator(self, n):
        return self.binary(n, self.text(self.field(n, "operator")), self.expr(self.field(n, "left")),
                           self.expr(self.field(n, "right")))

    def e_not_operator(self, n):
        return self.negate(n)

    def e_unary_operator(self, n):
        inner = self.expr(self.field(n, "argument"))
        if isinstance(inner, Const) and isinstance(inner.value, (int, float)) and self.text(n).startswith("-"):
            return self.mk(Const, n, -inner.value)
        return inner

    def e_comparison_operator(self, n):
        kids = self.kids(n)
        ops = [" ".join(self.text(c).split()) for c in n.children_by_field_name("operators")]
        out = None
        for i, op in enumerate(ops):
            if i + 1 >= len(kids):
                break
            one = self.binary(n, op, self.expr(kids[i]), self.expr(kids[i + 1]))
            out = one if out is None else self.binary(n, "and", out, one)
        return out or self.mk(Other, n, [self.expr(k) for k in kids])

    def e_conditional_expression(self, n):
        k = self.kids(n)
        return self.mk(Cond, n, self.expr(k[1]), self.expr(k[0]), self.expr(k[2]))

    def e_named_expression(self, n):
        return self.mk(Let, n, self.expr(self.field(n, "name")), self.expr(self.field(n, "value")))

    def e_lambda(self, n):
        body = self.field(n, "body")
        f = self.add_func(n, f"lambda@{n.start_point[0] + 1}", self.params(self.field(n, "parameters")),
                          lambda: [self.mk(Return, body, self.expr(body))], "lambda")
        return self.mk(Lambda, n, f.qual)

    def e_list(self, n):
        return self.seq(n, "list")

    def e_tuple(self, n):
        return self.seq(n, "tuple")

    e_pattern_list = e_tuple_pattern = e_list_pattern = e_expression_list = e_tuple

    def e_set(self, n):
        return self.seq(n, "set")

    def e_list_splat(self, n):
        return self.mk(Star, n, self.first_kid(n))

    e_dictionary_splat = e_list_splat_pattern = e_list_splat
    e_await = Builder.first_kid
    e_type = Builder.first_kid

    def e_dictionary(self, n):
        items = []
        for c in self.kids(n):
            if c.type == "pair":
                k = self.expr(self.field(c, "key"))
                items.append((k.value if isinstance(k, Const) else k, self.expr(self.field(c, "value"))))
            else:
                items.append((None, self.first_kid(c)))
        return self.mk(Map, n, items)

    def comp(self, n):
        clauses = []
        for c in self.kids(n)[1:]:
            if c.type == "for_in_clause":
                clauses.append(("for", self.expr(self.field(c, "left")), self.expr(self.field(c, "right"))))
            elif c.type == "if_clause":
                clauses.append(("if", self.first_kid(c), None))
        body = self.field(n, "body")
        elts = [self.expr(self.field(body, "key")), self.expr(self.field(body, "value"))] if body.type == "pair" else [
            self.expr(body)]
        return self.mk(Comp, n, clauses, elts)

    e_list_comprehension = e_set_comprehension = e_dictionary_comprehension = e_generator_expression = comp

    def e_lambda_parameters(self, n):
        return self.mk(Other, n, [])

    def e_comment(self, n):
        return self.mk(Other, n, [])
