"""Java: cây tree-sitter sang IR."""
import re

from ..ir import (Assign, Attr, Call, Bin, Bool, Cls, Cmp, Const, Index, Let, Loop, Map, Name, Other, Param, Return, Seq, Try, With)
from .typed import Typed

_LISTS = {"List.of", "Set.of", "Arrays.asList", "Stream.of", "ImmutableList.of", "ImmutableSet.of", "Collections.singletonList",
          "EnumSet.of", "List.copyOf", "Set.copyOf"}


class Java(Typed):
    lang = "java"
    blocks = frozenset({"program", "block", "constructor_body"})

    # ---- file ----
    def s_package_declaration(self, n):
        self.m.namespace = self.text(self.kids(n)[0])
        return []

    def s_import_declaration(self, n):
        full = self.text(self.kids(n)[0])
        if any(c.type in ("asterisk", "static") for c in n.children):
            return []
        space, _, name = full.rpartition(".")
        self.m.imports[name] = (space, name)
        return []

    # ---- lớp ----
    s_class_declaration = s_record_declaration = Typed.klass

    def s_enum_declaration(self, n):
        out = self.klass(n)
        c = self.m.classes[".".join([*self.scope, self.text(self.field(n, "name"))])]
        c.bases.insert(0, "%enum")
        for k in self.kids(self.field(n, "body")):
            if k.type == "enum_constant":
                c.attrs[self.text(self.field(k, "name"))] = self.mk(Const, k, self.text(self.field(k, "name")))
        return out

    s_annotation_type_declaration = Typed.nothing

    def bases(self, n) -> list[str]:
        out = []
        for c in n.children:
            if c.type in ("superclass", "super_interfaces", "extends_interfaces"):
                for t in self.kids(c):
                    out += [self.text(x) for x in (self.kids(t) if t.type == "type_list" else [t])]
        return out

    def marks(self, n) -> list:
        mods = next((c for c in n.children if c.type == "modifiers"), None)
        return [self.expr(c) for c in self.kids(mods) if c.type.endswith("annotation")] if mods else []

    def header(self, n):
        return self.params(n) if n.type == "record_declaration" else []

    def params(self, n) -> list:
        out = []
        for p in self.kids(self.field(n, "parameters")) if self.field(n, "parameters") else []:
            star = p.type == "spread_parameter"
            if star:
                kind = next(c for c in self.kids(p) if c.type != "modifiers")
                name = next(self.field(c, "name") for c in self.kids(p) if c.type == "variable_declarator")
            elif p.type == "formal_parameter":
                kind, name = self.field(p, "type"), self.field(p, "name")
            else:
                continue
            out.append(Param(self.text(name), None, self.text(kind), None, self.marks(p), star))
        return out

    def m_method_declaration(self, n, c: Cls):
        self.method(n, self.text(self.field(n, "name")), self.field(n, "body"), c)

    def m_constructor_declaration(self, n, c: Cls):
        self.method(n, "constructor", self.field(n, "body"), c)

    def m_field_declaration(self, n, c: Cls):
        kind = self.text(self.field(n, "type"))
        for d in n.children_by_field_name("declarator"):
            value = self.field(d, "value")
            c.attrs[self.text(self.field(d, "name"))] = self.expr(value) if value is not None else self.typed(n, kind)

    # ---- câu lệnh ----
    def s_local_variable_declaration(self, n):
        kind = self.text(self.field(n, "type"))
        return [self.declare(d, self.field(d, "name"), kind, self.expr(self.field(d, "value")))
                for d in n.children_by_field_name("declarator")]

    def s_for_statement(self, n):
        return self.loop(n, self.field(n, "init"))

    def s_enhanced_for_statement(self, n):
        name = self.field(n, "name")
        return [self.mk(Loop, n, self.mk(Name, name, self.text(name)), self.expr(self.field(n, "value")), None, self.block(self.field(n, "body")))]

    def s_try_statement(self, n):
        res = self.field(n, "resources")
        body = self.block(self.field(n, "body"))
        for r in reversed(self.kids(res) if res else []):
            name, value = self.field(r, "name"), self.field(r, "value")
            if value is not None:
                body = [self.mk(With, r, [(self.expr(value), self.mk(Name, name, self.text(name)))], body)]
        handlers = [self.block(self.field(c, "body")) for c in self.kids(n) if c.type == "catch_clause"]
        final = next((c for c in self.kids(n) if c.type == "finally_clause"), None)
        return [self.mk(Try, n, body, handlers, self.block(self.kids(final)[0]) if final else [])]

    s_try_with_resources_statement = s_try_statement

    def s_synchronized_statement(self, n):
        return self.block(self.field(n, "body"))

    def arms(self, n, as_value: bool) -> list:
        out = []
        for g in self.kids(self.field(n, "body")):
            labels = [c for c in self.kids(g) if c.type == "switch_label"]
            rest = [c for c in self.kids(g) if c.type != "switch_label"]
            tests = [self.expr(k) for c in labels for k in self.kids(c)]
            if any(self.text(c).startswith("default") for c in labels):
                tests = None
            if as_value:
                out.append((tests, self.result(rest)))
            else:
                body = []
                for c in rest:
                    body += self.block(c) if c.type == "block" else self.stmt(c)
                out.append((tests, body))
        return out

    def result(self, nodes):
        """Giá trị của một nhánh switch: biểu thức sau ->, hoặc giá trị yield cuối cùng trong khối."""
        last = nodes[-1] if nodes else None
        while last is not None and last.type in ("block", "expression_statement", "yield_statement") and self.kids(last):
            last = self.kids(last)[-1]
        return self.expr(last)

    def s_switch_expression(self, n):
        return self.cases(n, self.expr(self.field(n, "condition")), self.arms(n, False))

    s_switch_statement = s_switch_expression

    def e_switch_expression(self, n):
        return self.choose(n, self.expr(self.field(n, "condition")), self.arms(n, True))

    def s_yield_statement(self, n):
        return [self.mk(Return, n, self.first_kid(n))]

    # ---- biểu thức ----
    def e_annotation(self, n):
        args, kwargs = [], {}
        for c in self.kids(self.field(n, "arguments")) if self.field(n, "arguments") else []:
            if c.type == "element_value_pair":
                kwargs[self.text(self.field(c, "key"))] = self.expr(self.field(c, "value"))
            else:
                args.append(self.expr(c))
        return self.mk(Call, n, self.mk(Name, n, self.last(self.field(n, "name"))), args, kwargs, "")

    e_marker_annotation = e_annotation

    def last(self, n) -> str:
        """Tên ngắn của một kiểu: java.io.File thành File, List<String> thành List."""
        return re.sub(r"<.*", "", self.text(n), flags=re.S).rsplit(".", 1)[-1].strip()

    def e_type_identifier(self, n):
        return self.mk(Name, n, self.last(n))

    e_scoped_type_identifier = e_generic_type = e_type_identifier

    def e_class_literal(self, n):
        return self.expr(self.kids(n)[0])

    def e_string_literal(self, n):
        t = self.text(n)
        return self.mk(Const, n, t[3:-3].lstrip("\r\n") if t.startswith('"""') else self.unescape(t[1:-1]))

    def e_character_literal(self, n):
        return self.mk(Const, n, self.unescape(self.text(n)[1:-1]))

    e_decimal_integer_literal = e_hex_integer_literal = e_octal_integer_literal = e_binary_integer_literal = Typed.number
    e_decimal_floating_point_literal = Typed.number

    def e_field_access(self, n):
        return self.mk(Attr, n, self.expr(self.field(n, "object")), self.text(self.field(n, "field")))

    def e_array_access(self, n):
        return self.mk(Index, n, self.expr(self.field(n, "array")), self.expr(self.field(n, "index")))

    def e_array_initializer(self, n):
        return self.seq(n)

    e_element_value_array_initializer = e_array_initializer

    def e_array_creation_expression(self, n):
        value = self.field(n, "value")
        return self.expr(value) if value is not None else self.mk(Other, n, [])

    def e_cast_expression(self, n):
        return self.expr(self.field(n, "value"))

    def e_unary_expression(self, n):
        return self.unary(n)

    def e_update_expression(self, n):
        arg = self.first_kid(n)
        return self.mk(Bin, n, "++", arg, arg)

    def e_instanceof_expression(self, n):
        left, name = self.expr(self.field(n, "left")), self.field(n, "name")
        test = self.mk(Cmp, n, "instanceof", left, self.mk(Const, n, None))
        return self.mk(Bool, n, "and", [test, self.mk(Let, name, self.mk(Name, name, self.text(name)), left)]) if name is not None else test

    def e_method_reference(self, n):
        kids = self.kids(n)
        return self.mk(Attr, n, self.expr(kids[0]), self.text(kids[-1])) if len(kids) > 1 else self.expr(kids[0])

    def e_object_creation_expression(self, n):
        return self.mk(Call, n, self.expr(self.field(n, "type")), [self.expr(c) for c in self.kids(self.field(n, "arguments"))], {}, "new")

    def e_method_invocation(self, n):
        obj, name = self.field(n, "object"), self.text(self.field(n, "name"))
        args = [self.expr(c) for c in self.kids(self.field(n, "arguments"))]
        if obj is None:
            return self.mk(Call, n, self.mk(Name, self.field(n, "name"), name), args, {}, "")
        recv = self.expr(obj)
        full = f"{self.last(obj)}.{name}" if obj.type in ("identifier", "field_access") else ""
        if name in ("equals", "equalsIgnoreCase", "contentEquals") and args:
            return self.equals(n, name, recv, args)
        if full in _LISTS:
            return args[0] if name == "copyOf" else self.mk(Seq, n, args, "list")
        if full in ("Map.of", "ImmutableMap.of"):
            return self.mk(Map, n, list(zip(args[::2], args[1::2])))
        if full == "String.format" and args:
            if len(args) > 1 and isinstance(args[0], Attr):       # String.format(Locale.US, "...", x)
                args = args[1:]
            return self.printf(n, args[0], args[1:])
        if name == "formatted":
            return self.printf(n, recv, args)
        if full == "String.join" and args:
            items = args[1] if len(args) == 2 else self.mk(Seq, n, args[1:], "list")
            return self.mk(Call, n, self.mk(Attr, n, args[0], "join"), [items], {}, "")
        return self.mk(Call, n, self.mk(Attr, n, recv, name), args, {}, "")

    def s_explicit_constructor_invocation(self, n):
        return [self.mk(Assign, n, self.mk(Name, n, self.tmp()), self.mk(Other, n, [self.expr(c) for c in self.kids(self.field(n, "arguments"))]), False)]
