"""C#: cây tree-sitter sang IR."""
import re

from ..ir import (Assign, Attr, Bin, Bool, Call, Cls, Cmp, Comp, Concat, Const, If, Index, Lambda, Let, Loop, Map, Name, Not, Other, Param,
                  Seq, Try, With)
from .typed import Typed

# Tên hàm chuỗi và danh sách được đổi sang cách viết chung mà bộ phân tích đã hiểu.
_SAME = {"Trim": "trim", "TrimStart": "trimStart", "TrimEnd": "trimEnd", "ToString": "toString", "Replace": "replace", "Split": "split",
         "StartsWith": "startsWith", "Contains": "contains", "ContainsKey": "containsKey", "Substring": "substring", "IndexOf": "indexOf",
         "ToLower": "toLowerCase", "ToLowerInvariant": "toLowerCase", "ToUpper": "toUpperCase", "ToUpperInvariant": "toUpperCase",
         "IsMatch": "search"}
_HOLE = re.compile(r"\{(\d+)[^{}]*\}")


class CSharp(Typed):
    lang = "csharp"
    blocks = frozenset({"compilation_unit", "block", "declaration_list", "global_statement"})

    def __init__(self, path, src):
        super().__init__(path, src)
        self.chain: list = []           # vế trái của ?. đang xét

    # ---- file ----
    def s_global_statement(self, n):
        return self.block(n)

    def s_using_directive(self, n):
        kids = self.kids(n)
        alias = self.field(n, "name")
        space, _, name = self.text(kids[-1]).rpartition(".")
        if alias is not None and len(kids) > 1:
            self.m.imports[self.text(alias)] = (space, re.sub(r"<.*", "", name))
        else:
            self.m.stars.append(self.text(kids[-1]))
        return []

    def s_namespace_declaration(self, n):
        self.m.namespace = self.m.namespace or self.text(self.field(n, "name"))
        body, out = self.field(n, "body"), []
        for c in self.kids(body or n):
            if c != self.field(n, "name"):
                out += self.stmt(c)
        return out

    s_file_scoped_namespace_declaration = s_namespace_declaration
    s_extern_alias_directive = s_delegate_declaration = s_attribute_list = Typed.nothing

    # ---- lớp ----
    s_class_declaration = s_record_declaration = s_struct_declaration = Typed.klass

    def s_enum_declaration(self, n):
        out = self.klass(n)
        c = self.m.classes[".".join([*self.scope, self.text(self.field(n, "name"))])]
        c.bases.insert(0, "%enum")
        for k in self.kids(self.field(n, "body")):
            c.attrs[self.text(self.field(k, "name"))] = self.mk(Const, k, self.text(self.field(k, "name")))
        return out

    def bases(self, n) -> list[str]:
        base = next((c for c in n.children if c.type == "base_list"), None)
        return [self.text(c) for c in self.kids(base) if c.type != "argument_list"] if base else []

    def marks(self, n) -> list:
        return [self.attribute(a) for c in n.children if c.type == "attribute_list" for a in self.kids(c) if a.type == "attribute"]

    def attribute(self, n):
        box = next((c for c in self.kids(n) if c.type == "attribute_argument_list"), None)
        args, kwargs = self.arguments(box)
        return self.mk(Call, n, self.mk(Name, n, self.last(self.field(n, "name")).removesuffix("Attribute")), args, kwargs, "")

    def header(self, n):
        box = next((c for c in n.children if c.type == "parameter_list"), None)
        return self.param_list(box)

    def params(self, n) -> list:
        return self.param_list(n if n.type == "parameter_list" else self.field(n, "parameters"))

    def param_list(self, box) -> list:
        out = []
        for p in self.kids(box) if box is not None else []:
            if p.type != "parameter":
                continue
            kind, name = self.field(p, "type"), self.field(p, "name")
            rest = [c for c in self.kids(p) if c not in (kind, name) and c.type not in ("attribute_list", "modifier")]
            out.append(Param(self.text(name), self.expr(rest[-1]) if rest else None, self.text(kind) if kind else "", None, self.marks(p)))
        last = box.children_by_field_name("name") if box is not None else []
        if last:                        # params string[] r nằm thẳng trong danh sách
            out.append(Param(self.text(last[0]), None, "", None, [], True))
        return out

    def m_method_declaration(self, n, c: Cls):
        self.method(n, self.text(self.field(n, "name")), self.field(n, "body"), c)

    def m_constructor_declaration(self, n, c: Cls):
        self.method(n, "constructor", self.field(n, "body"), c)

    def m_field_declaration(self, n, c: Cls):
        for name, kind, value in self.variables(next(k for k in self.kids(n) if k.type == "variable_declaration")):
            c.attrs[self.text(name)] = self.expr(value) if value is not None else self.typed(n, kind)

    def m_property_declaration(self, n, c: Cls):
        value, name = self.field(n, "value"), self.text(self.field(n, "name"))
        got = self.first_kid(value) if value is not None and value.type == "arrow_expression_clause" else self.expr(value)
        c.attrs[name] = got if isinstance(got, (Const, Seq, Map)) else self.typed(n, self.text(self.field(n, "type")))

    # ---- câu lệnh ----
    def variables(self, n):
        kind = self.text(self.field(n, "type"))
        for d in self.kids(n):
            if d.type == "variable_declarator":
                rest = [c for c in self.kids(d) if c != self.field(d, "name")]
                yield self.field(d, "name") or self.kids(d)[0], kind, rest[-1] if rest else None

    def s_variable_declaration(self, n):
        return [self.declare(name, name, kind, self.expr(value)) for name, kind, value in self.variables(n)]

    def s_local_declaration_statement(self, n):
        return self.s_variable_declaration(next(c for c in self.kids(n) if c.type == "variable_declaration"))

    def s_local_function_statement(self, n):
        name, body = self.field(n, "name"), self.field(n, "body")
        c = Cls("", "", [], 0, 0)
        self.method(n, self.text(name), body, c)
        return [self.mk(Assign, name, self.mk(Name, name, self.text(name)), self.mk(Lambda, n, c.methods[self.text(name)]), False)]

    def s_for_statement(self, n):
        return self.loop(n, self.field(n, "initializer"))

    def s_foreach_statement(self, n):
        left = self.field(n, "left")
        target = self.mk(Name, left, self.text(left)) if left.type == "identifier" else self.expr(left)
        return [self.mk(Loop, n, target, self.expr(self.field(n, "right")), None, self.block(self.field(n, "body")))]

    def s_using_statement(self, n):
        body, head = self.block(self.field(n, "body")), self.kids(n)[0]
        if head.type == "variable_declaration":
            return [*self.s_variable_declaration(head), *body]
        return [self.mk(With, n, [(self.expr(head), None)], body)]

    def s_lock_statement(self, n):
        return self.block(self.kids(n)[-1])

    s_checked_statement = s_unsafe_statement = s_fixed_statement = s_lock_statement

    def s_try_statement(self, n):
        handlers = [self.block(self.field(c, "body")) for c in self.kids(n) if c.type == "catch_clause"]
        final = next((c for c in self.kids(n) if c.type == "finally_clause"), None)
        return [self.mk(Try, n, self.block(self.field(n, "body")), handlers, self.block(self.kids(final)[0]) if final else [])]

    def s_switch_statement(self, n):
        arms, subject = [], self.expr(self.field(n, "value"))
        for g in self.kids(self.field(n, "body")):
            tests, body = [], []
            for c in self.kids(g):
                if c.type.endswith("_pattern"):
                    tests += [self.expr(k) for k in self.kids(c)] if c.type == "constant_pattern" else [self.call(c, "%type")]
                elif c.type != "when_clause":
                    body += self.stmt(c)
            arms.append((tests or None, body))
        return self.cases(n, subject, arms)

    def s_yield_statement(self, n):
        return [self.mk(Assign, n, self.mk(Name, n, self.tmp()), self.first_kid(n), False)]

    # ---- biểu thức ----
    def last(self, n) -> str:
        return re.sub(r"<.*", "", self.text(n), flags=re.S).rsplit(".", 1)[-1].strip().rstrip("?")

    def e_generic_name(self, n):
        return self.mk(Name, n, self.last(n))

    e_qualified_name = e_alias_qualified_name = e_predefined_type = e_nullable_type = e_generic_name

    def e_string_literal(self, n):
        return self.mk(Const, n, self.unescape(self.text(n)[1:-1]))

    def e_verbatim_string_literal(self, n):
        return self.mk(Const, n, self.text(n)[2:-1].replace('""', '"'))

    def e_raw_string_literal(self, n):
        return self.mk(Const, n, "".join(self.text(c) for c in self.kids(n) if c.type == "raw_string_content"))

    e_character_literal = e_string_literal

    def e_interpolated_string_expression(self, n):
        parts = []
        for c in self.kids(n):
            if c.type == "interpolation":
                parts += [self.expr(k) for k in self.kids(c) if not k.type.startswith("interpolation_")][:1]
            elif c.type in ("string_content", "escape_sequence"):
                parts.append(self.mk(Const, c, self.unescape(self.text(c))))
        return self.mk(Concat, n, parts, "f")

    e_integer_literal = e_real_literal = Typed.number

    def e_boolean_literal(self, n):
        return self.mk(Const, n, self.text(n) == "true")

    e_base = Typed.e_this

    def e_member_access_expression(self, n):
        if self.text(n) == "System.IO.Path":        # tên đầy đủ của Path, dùng khi file không có using System.IO
            return self.mk(Name, n, "Path")
        return self.mk(Attr, n, self.expr(self.field(n, "expression")), self.last(self.field(n, "name")))

    def e_conditional_access_expression(self, n):
        self.chain.append(self.expr(self.field(n, "condition")))
        try:
            return self.expr(self.kids(n)[-1])
        finally:
            self.chain.pop()

    def e_member_binding_expression(self, n):
        return self.mk(Attr, n, self.chain[-1] if self.chain else self.mk(Other, n, []), self.last(self.field(n, "name")))

    def key(self, n):
        kids = self.kids(n)
        return self.expr(kids[0]) if kids else self.mk(Const, n, None)

    e_argument = Typed.first_kid

    def e_element_access_expression(self, n):
        return self.mk(Index, n, self.expr(self.field(n, "expression")), self.key(self.field(n, "subscript")))

    def e_element_binding_expression(self, n):
        return self.mk(Index, n, self.chain[-1], self.key(n)) if self.chain else self.key(n)

    def e_declaration_expression(self, n):
        name = self.field(n, "name")
        if name is not None:
            return self.mk(Name, name, self.text(name))
        box = next((c for c in self.kids(n) if c.type == "parenthesized_variable_designation"), None)
        return self.mk(Seq, n, [self.mk(Name, c, self.text(c)) for c in self.kids(box)], "tuple") if box else self.mk(Other, n, [])

    def e_tuple_expression(self, n):
        return self.mk(Seq, n, [self.expr(self.kids(c)[-1]) for c in self.kids(n)], "tuple")

    def e_cast_expression(self, n):
        return self.expr(self.field(n, "value"))

    def e_as_expression(self, n):
        return self.expr(self.field(n, "left") or self.kids(n)[0])

    def e_is_expression(self, n):
        return self.mk(Cmp, n, "instanceof", self.expr(self.field(n, "left")), self.mk(Const, n, None))

    def e_is_pattern_expression(self, n):
        return self.pattern(self.field(n, "pattern"), self.expr(self.field(n, "expression")))

    def pattern(self, p, subject):
        kids = self.kids(p)
        if p.type == "constant_pattern":
            value = self.expr(kids[0])
            return self.mk(Cmp, p, "is" if value.value is None else "==", subject, value) if isinstance(value, Const) else self.mk(
                Cmp, p, "==", subject, value)
        if p.type == "negated_pattern":
            return self.mk(Not, p, self.pattern(kids[-1], subject))
        if p.type in ("or_pattern", "and_pattern"):
            return self.mk(Bool, p, p.type[:-8], [self.pattern(kids[0], subject), self.pattern(kids[-1], subject)])
        name = self.field(p, "name")
        test = self.mk(Cmp, p, "instanceof", subject, self.mk(Const, p, None))
        if name is not None and name.type == "identifier":
            return self.mk(Bool, p, "and", [test, self.mk(Let, name, self.mk(Name, name, self.text(name)), subject)])
        return test

    def e_prefix_unary_expression(self, n):
        return self.unary(n)

    def e_postfix_unary_expression(self, n):
        arg = self.first_kid(n)
        return arg if self.text(n).endswith("!") else self.mk(Bin, n, "++", arg, arg)

    def e_switch_expression(self, n):
        kids, arms = self.kids(n), []
        for a in kids[1:]:
            ks = [k for k in self.kids(a) if k.type != "when_clause"]
            tests = None if ks[0].type == "discard" else [self.expr(k) for k in self.kids(ks[0])] if ks[0].type == "constant_pattern" else [
                self.call(ks[0], "%type")]
            arms.append((tests, self.expr(ks[-1])))
        return self.choose(n, self.expr(kids[0]), arms)

    def e_array_creation_expression(self, n):
        box = next((c for c in self.kids(n) if c.type == "initializer_expression"), None)
        return self.seq(box) if box is not None else self.mk(Other, n, [])

    e_implicit_array_creation_expression = e_array_creation_expression

    def e_initializer_expression(self, n):
        return self.seq(n)

    def e_collection_expression(self, n):
        return self.mk(Seq, n, [self.expr(self.kids(c)[0].named_children[0]) for c in self.kids(n)], "list")

    def e_anonymous_object_creation_expression(self, n):
        items, kids = [], n.children
        for i, c in enumerate(kids):
            if c.is_named and not (i + 1 < len(kids) and kids[i + 1].type == "="):
                named = i > 1 and kids[i - 1].type == "="
                items.append((self.text(kids[i - 2]) if named else self.text(c).rsplit(".", 1)[-1], self.expr(c)))
        return self.mk(Map, n, items)

    def e_object_creation_expression(self, n):
        kind = self.field(n, "type")
        args, kwargs = self.arguments(next((c for c in self.kids(n) if c.type == "argument_list"), None))
        init = next((c for c in self.kids(n) if c.type == "initializer_expression"), None)
        pairs, plain = [], []
        for c in self.kids(init) if init else []:
            left = self.field(c, "left") if c.type == "assignment_expression" else None
            if left is not None and left.type == "identifier":
                kwargs[self.text(left)] = self.expr(self.field(c, "right"))
            elif left is not None:
                pairs.append((self.expr(left), self.expr(self.field(c, "right"))))
            elif c.type == "initializer_expression" and len(self.kids(c)) == 2:
                pairs.append(tuple(self.expr(k) for k in self.kids(c)))
            else:
                plain.append(self.expr(c))
        if pairs:
            return self.mk(Map, n, pairs)
        if plain:
            return self.mk(Seq, n, plain, "list")
        return self.mk(Call, n, self.expr(kind) if kind is not None else self.mk(Name, n, "%new"), args, kwargs, "new")

    e_implicit_object_creation_expression = e_object_creation_expression

    def e_typeof_expression(self, n):
        return self.expr(self.field(n, "type") or self.kids(n)[0])

    def e_query_expression(self, n):
        clauses, out = [], None
        for c in self.kids(n):
            if c.type == "from_clause":
                name = self.field(c, "name")
                clauses.append(("for", self.mk(Name, name, self.text(name)), self.expr(self.kids(c)[-1])))
            elif c.type == "where_clause":
                clauses.append(("if", self.first_kid(c), None))
            elif c.type == "select_clause":
                out = self.first_kid(c)
        return self.mk(Comp, n, clauses, [out] if out else [])

    def arguments(self, box):
        args, kwargs = [], {}
        for c in self.kids(box) if box is not None else []:
            name = self.field(c, "name")
            value = self.expr((self.kids(c) or c.children)[-1])
            if name is not None and len(self.kids(c)) > 1:
                kwargs[self.text(name)] = value
            else:
                args.append(value)
        return args, kwargs

    def e_invocation_expression(self, n):
        fn, box = self.field(n, "function"), self.field(n, "arguments")
        args, kwargs = self.arguments(box)
        if fn.type not in ("member_access_expression", "member_binding_expression"):
            return self.mk(Call, n, self.expr(fn), args, kwargs, "")
        f = self.expr(fn)
        name = f.name
        static = f.obj.id if isinstance(f.obj, Name) else ""
        outs = [i for i, c in enumerate(self.kids(box)) if self.text(c).startswith("out ")]
        if name == "TryParse" and outs:
            return self.mk(Let, n, args[outs[-1]], self.call(n, "%num", args[0]))
        if name == "TryGetValue" and len(args) == 2 and outs:
            return self.mk(Bool, n, "and", [self.mk(Cmp, n, "in", args[0], f.obj),
                                            self.mk(Let, n, args[1], self.mk(Index, n, f.obj, args[0]))])
        if static in ("string", "String"):
            if name == "Format" and args and isinstance(args[0], Const) and isinstance(args[0].value, str):
                parts = []
                for i, piece in enumerate(_HOLE.split(args[0].value)):
                    if i % 2 and int(piece) + 1 < len(args):
                        parts.append(args[int(piece) + 1])
                    elif not i % 2:
                        parts.append(self.mk(Const, n, piece))
                return self.mk(Concat, n, parts, "format")
            if name == "Concat":
                return self.mk(Concat, n, args, "+")
            if name == "Join" and len(args) > 1:
                items = args[1] if len(args) == 2 else self.mk(Seq, n, args[1:], "list")
                return self.mk(Call, n, self.mk(Attr, n, args[0], "join"), [items], {}, "")
            if name.startswith("IsNullOr"):
                return self.mk(Not, n, args[0])
        if name == "Equals" and args:
            return self.equals(n, name, f.obj, args[:2] if static in ("string", "String", "object") else args[:1])
        if static == "Regex" and name in ("IsMatch", "Match") and len(args) > 1:
            return self.mk(Call, n, self.mk(Attr, n, self.mk(Name, n, "re"), "search"), [args[1], args[0]], {}, "")
        if static == "Regex" and name == "Replace" and len(args) > 2:
            return self.mk(Call, n, self.mk(Attr, n, self.mk(Name, n, "re"), "sub"), [args[1], args[2], args[0]], {}, "")
        f.name = _SAME.get(name, name)
        return self.mk(Call, n, f, args, kwargs, "")
