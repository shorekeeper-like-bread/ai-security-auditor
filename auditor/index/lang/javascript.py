"""JavaScript và TypeScript: cây tree-sitter sang IR."""
import json
import re

from ..ir import (Assign, Attr, Bin, Call, ClassRef, Cls, Concat, Cond, Const, Eval, If, Index, Jump, Lambda, Let, Loop, Map,
                  Name, Not, Other, Param, Raise, Regex, Return, Star, Try)
from .base import Builder

_FUNCS = {"function_expression", "function", "arrow_function", "generator_function", "function_declaration",
          "generator_function_declaration", "method_definition"}


class JavaScript(Builder):
    lang = "javascript"
    skip = Builder.skip | {"decorator", "html_comment", "hash_bang_line"}
    blocks = frozenset({"program", "statement_block"})

    # ---- câu lệnh ----
    def s_expression_statement(self, n):
        c = self.kids(n)[0] if self.kids(n) else None
        if c is None:
            return []
        if c.type == "assignment_expression":
            return self.assignment(c)
        if c.type == "augmented_assignment_expression":
            return [self.augmented(c)]
        if c.type == "sequence_expression":
            return [self.mk(Eval, k, self.expr(k)) for k in self.kids(c)]
        return [self.mk(Eval, c, self.expr(c))]

    def assignment(self, n):
        right = self.field(n, "right")
        if right.type == "assignment_expression":
            inner = self.assignment(right)
            return [*inner, *self.bind(n, self.field(n, "left"), inner[-1].target)]
        return self.bind(n, self.field(n, "left"), self.value_named(right, self.field(n, "left")))

    def augmented(self, n):
        left, right = self.expr(self.field(n, "left")), self.expr(self.field(n, "right"))
        op = self.text(self.field(n, "operator"))[:-1]
        return self.mk(Assign, n, left, self.binary(n, op, left, right), True)

    def value_named(self, value, target):
        """Hàm vô danh gán cho biến thì mang tên biến đó, để người đọc nhận ra."""
        if value is not None and value.type in _FUNCS and target is not None:
            name = self.text(target).rsplit(".", 1)[-1]
            if re.fullmatch(r"[\w$]+", name):
                return self.function(value, name)
        return self.expr(value)

    def bind(self, at, pattern, value) -> list:
        """Gán giá trị vào mẫu; mẫu tách { a, b: c } thành nhiều phép gán đơn."""
        t = pattern.type
        if t in ("object_pattern", "array_pattern"):
            out = []
            if not isinstance(value, (Name, Attr)):
                tmp = self.mk(Name, at, self.tmp())
                out.append(self.mk(Assign, at, tmp, value, False))
                value = tmp
            for i, c in enumerate(self.kids(pattern)):
                default = None
                if c.type in ("object_assignment_pattern", "assignment_pattern"):
                    default, c = self.field(c, "right"), self.field(c, "left")
                if c.type == "shorthand_property_identifier_pattern":
                    target, got = c, self.mk(Attr, c, value, self.text(c))
                elif c.type == "pair_pattern":
                    target, key = self.field(c, "value"), self.text(self.field(c, "key")).strip("'\"")
                    if target.type == "assignment_pattern":
                        default, target = self.field(target, "right"), self.field(target, "left")
                    got = self.mk(Attr, c, value, key)
                elif c.type == "rest_pattern":
                    target, got = self.kids(c)[0], value
                elif t == "array_pattern":
                    target, got = c, self.mk(Index, c, value, self.mk(Const, c, i))
                else:
                    continue
                if default is not None:
                    got = self.binary(c, "||", got, self.expr(default))
                out += self.bind(c, target, got)
            return out
        target = self.mk(Name, pattern, self.text(pattern)) if t.endswith("identifier") or t.endswith(
            "identifier_pattern") else self.expr(pattern)
        return [self.mk(Assign, at, target, value, False)]

    def s_lexical_declaration(self, n):
        out = []
        for c in self.kids(n):
            if c.type == "variable_declarator":
                name, value = self.field(c, "name"), self.field(c, "value")
                if value is not None:
                    out += self.bind(c, name, self.value_named(value, name))
        return out

    s_variable_declaration = s_lexical_declaration

    def s_throw_statement(self, n):
        return [self.mk(Raise, n, self.first_kid(n))]

    def s_if_statement(self, n):
        alt = self.field(n, "alternative")
        return [self.mk(If, n, self.expr(self.field(n, "condition")), self.block(self.field(n, "consequence")),
                        self.block(self.kids(alt)[0]) if alt and self.kids(alt) else [])]

    def s_for_statement(self, n):
        init, inc = self.field(n, "initializer"), self.field(n, "increment")
        cond = self.field(n, "condition")
        body = self.block(self.field(n, "body"))
        if inc:
            body.append(self.mk(Eval, inc, self.expr(inc)))
        return [*(self.stmt(init) if init else []),
                self.mk(Loop, n, None, None, self.expr(cond) if cond and cond.type != "empty_statement" else None, body)]

    def s_for_in_statement(self, n):
        left = self.field(n, "left")
        target = self.mk(Name, left, self.text(left) if left.type == "identifier" else self.tmp())
        body = [] if left.type == "identifier" else self.bind(left, left, target)
        return [self.mk(Loop, n, target, self.expr(self.field(n, "right")), None,
                        body + self.block(self.field(n, "body")))]

    def s_while_statement(self, n):
        return [self.mk(Loop, n, None, None, self.expr(self.field(n, "condition")), self.block(self.field(n, "body")))]

    s_do_statement = s_while_statement

    def s_try_statement(self, n):
        h, f = self.field(n, "handler"), self.field(n, "finalizer")
        return [self.mk(Try, n, self.block(self.field(n, "body")), [self.block(self.field(h, "body"))] if h else [],
                        self.block(self.field(f, "body")) if f else [])]

    def s_switch_statement(self, n):
        subject, orelse = self.expr(self.field(n, "value")), []
        for c in reversed(self.kids(self.field(n, "body"))):
            body = []
            for s in c.children_by_field_name("body"):
                body += self.stmt(s)
            body = [x for x in body if not isinstance(x, Jump)]  # break chỉ thoát switch, không thoát vòng lặp
            if c.type == "switch_default":
                orelse = [*body, *orelse]
            else:
                test = self.mk(Bin, c, "case", subject, self.expr(self.field(c, "value")))
                orelse = [self.mk(If, c, self.binary(c, "==", test.left, test.right), body, orelse)]
        return orelse

    def s_labeled_statement(self, n):
        return self.block(self.field(n, "body"))

    def s_function_declaration(self, n):
        node = self.field(n, "name")
        name = self.text(node)
        return [self.mk(Assign, node, self.mk(Name, node, name), self.function(n, name), False)]

    s_generator_function_declaration = s_function_declaration

    def s_class_declaration(self, n):
        ref = self.klass(n)
        node = self.field(n, "name")
        return [self.mk(Assign, node, self.mk(Name, node, self.text(node)), ref, False)] if node else []

    s_abstract_class_declaration = s_class_declaration

    def s_interface_declaration(self, n):
        return []

    s_type_alias_declaration = s_ambient_declaration = s_function_signature = s_interface_declaration

    def s_enum_declaration(self, n):
        return []

    def s_internal_module(self, n):
        return self.block(self.field(n, "body"))

    def s_import_statement(self, n):
        src = self.field(n, "source")
        if src is None:
            return []
        spec = self.string(src)
        for clause in self.kids(n):
            if clause.type != "import_clause":
                continue
            for c in self.kids(clause):
                if c.type == "identifier":
                    self.m.imports[self.text(c)] = (spec, "default")
                elif c.type == "namespace_import":
                    self.m.imports[self.text(self.kids(c)[0])] = (spec, None)
                elif c.type == "named_imports":
                    for s in self.kids(c):
                        name = self.text(self.field(s, "name"))
                        alias = self.field(s, "alias")
                        self.m.imports[self.text(alias) if alias else name] = (spec, name)
        return []

    def s_export_statement(self, n):
        out, src = [], self.field(n, "source")
        decl, value = self.field(n, "declaration"), self.field(n, "value")
        spec = self.string(src) if src else None
        if decl is not None:
            out += self.stmt(decl)
            names = [s.target.id for s in out if isinstance(s, Assign) and isinstance(s.target, Name)
                     and not s.target.id.startswith("%")]
            if any(c.type == "default" for c in n.children) and names:
                out.append(self.export(n, "default", self.mk(Name, n, names[0])))
            out += [self.export(n, x, self.mk(Name, n, x)) for x in names]
        elif value is not None:
            out.append(self.export(n, "default", self.expr(value)))
        else:
            clause = next((c for c in self.kids(n) if c.type == "export_clause"), None)
            if clause is None and spec:
                self.m.stars.append(spec)
            for s in self.kids(clause) if clause else []:
                name = self.text(self.field(s, "name"))
                alias = self.field(s, "alias")
                if spec:
                    self.m.imports["export:" + name] = (spec, name)
                out.append(self.export(s, self.text(alias) if alias else name,
                                       self.mk(Name, s, "export:" + name if spec else name)))
        return out

    def export(self, n, name, value):
        return self.mk(Assign, n, self.mk(Attr, n, self.mk(Name, n, "exports"), name), value, False)

    # ---- hàm và lớp ----
    def function(self, n, name=None):
        name = name or (self.text(self.field(n, "name")) if self.field(n, "name") else f"hàm@{n.start_point[0] + 1}")
        body = self.field(n, "body")
        params, prologue = [], []
        one, many = self.field(n, "parameter"), self.field(n, "parameters")
        for i, p in enumerate([one] if one else self.kids(many) if many else []):
            decorators = [self.expr(self.kids_all(c)[0]) for c in p.children if c.type == "decorator"]
            ann = self.field(p, "type")
            default = self.field(p, "value")
            pattern = self.field(p, "pattern") or p
            if pattern.type == "assignment_pattern":
                default, pattern = self.field(pattern, "right"), self.field(pattern, "left")
            star = pattern.type == "rest_pattern"
            if star:
                pattern = self.kids(pattern)[0]
            pname = self.text(pattern)
            if pattern.type != "identifier":
                pname = f"%p{i}"
                prologue.append((pattern, pname))
            if any(c.type in ("accessibility_modifier", "readonly") for c in p.children):
                prologue.append((p, pname))  # constructor(private repo: Repo) tự gán this.repo
            params.append(Param(pname, self.expr(default) if default else None,
                                self.text(ann).lstrip(": ") if ann else "", None, decorators, star))

        def make():
            out = []
            for pattern, pname in prologue:
                source = self.mk(Name, pattern, pname)
                if pattern.type.endswith("_parameter"):
                    this = self.mk(Attr, pattern, self.mk(Name, pattern, "this"), pname)
                    out.append(self.mk(Assign, pattern, this, source, False))
                else:
                    out += self.bind(pattern, pattern, source)
            if body is None:
                return out
            if body.type == "statement_block":
                return out + self.block(body)
            return [*out, self.mk(Return, body, self.expr(body))]

        kind = "method" if self.cls else "function" if n.type != "arrow_function" else "lambda"
        f = self.add_func(n, name, params, make, kind)
        return self.mk(Lambda, n, f.qual)

    def kids_all(self, n):
        return [c for c in n.named_children if c.type != "comment"]

    def klass(self, n):
        node = self.field(n, "name")
        name = self.text(node) if node else f"lớp@{n.start_point[0] + 1}"
        heritage = next((c for c in n.children if c.type == "class_heritage"), None)
        bases = re.findall(r"[\w$.]+", re.sub(r"\b(extends|implements)\b|<[^>]*>", " ", self.text(heritage))) if heritage else []
        decos = [c for c in n.children if c.type == "decorator"]
        if n.parent is not None and n.parent.type == "export_statement":
            decos += [c for c in n.parent.children if c.type == "decorator"]
        cls = Cls(".".join([*self.scope, name]), name, bases, n.start_point[0] + 1, n.end_point[0] + 1,
                  decorators=[self.expr(self.kids_all(c)[0]) for c in decos])
        self.m.classes[cls.qual] = cls
        scope, outer = self.scope, self.cls
        self.scope, self.cls = [*scope, name], cls.qual
        pending = []
        for c in self.kids_all(self.field(n, "body")):
            if c.type == "decorator":
                pending.append(self.expr(self.kids_all(c)[0]))
                continue
            if c.type == "method_definition":
                key = self.text(self.field(c, "name")).strip("'\"")
                f = self.m.funcs[self.function(c, key).func]
                f.decorators = pending + [self.expr(self.kids_all(d)[0]) for d in c.children if d.type == "decorator"]
                cls.methods[key] = f.qual
                if key == "constructor":
                    cls.ctor_params = f.params
            elif c.type in ("field_definition", "public_field_definition"):
                key, value = self.field(c, "property") or self.field(c, "name"), self.field(c, "value")
                if key is not None and value is not None:
                    v = self.value_named(value, key)
                    if isinstance(v, Lambda):
                        cls.methods[self.text(key)] = v.func
                    else:
                        cls.attrs[self.text(key)] = v
            pending = []
        self.scope, self.cls = scope, outer
        return self.mk(ClassRef, n, cls.qual)

    def e_class(self, n):
        return self.klass(n)

    def e_function_expression(self, n):
        return self.function(n)

    e_function = e_arrow_function = e_generator_function = e_function_expression

    # ---- biểu thức ----
    def string(self, n) -> str:
        t = self.text(n)
        inner = t[1:-1]
        if "\\" not in inner:
            return inner
        try:
            return json.loads('"' + re.sub(r"\\(['`$])", r"\1", inner).replace('"', '\\"').replace('\\\\"', '\\"') + '"')
        except ValueError:
            return inner

    def e_string(self, n):
        return self.mk(Const, n, self.string(n))

    def e_template_string(self, n):
        parts = []
        for c in self.kids(n):
            if c.type == "template_substitution":
                parts.append(self.first_kid(c))
            elif parts and isinstance(parts[-1], Const) and c.type == "escape_sequence":
                parts[-1] = self.mk(Const, c, parts[-1].value + self.text(c))
            else:
                parts.append(self.mk(Const, c, self.text(c)))
        if all(isinstance(p, Const) for p in parts):
            return self.mk(Const, n, "".join(p.value for p in parts))
        return self.mk(Concat, n, parts, "tpl")

    def e_regex(self, n):
        return self.mk(Regex, n, self.text(self.field(n, "pattern")))

    def e_number(self, n):
        return self.number(n)

    def e_null(self, n):
        return self.mk(Const, n, None)

    e_undefined = e_null

    def e_this(self, n):
        return self.mk(Name, n, "this")

    e_super = e_property_identifier = e_shorthand_property_identifier = e_private_property_identifier = Builder.e_identifier

    def e_member_expression(self, n):
        return self.mk(Attr, n, self.expr(self.field(n, "object")), self.text(self.field(n, "property")))

    def e_subscript_expression(self, n):
        key = self.expr(self.field(n, "index"))
        obj = self.expr(self.field(n, "object"))
        return self.mk(Index, n, obj, key)

    def args(self, a):
        args = []
        for c in self.kids(a) if a else []:
            args.append(self.mk(Star, c, self.first_kid(c)) if c.type == "spread_element" else self.expr(c))
        return args

    def e_call_expression(self, n):
        fn, a = self.field(n, "function"), self.field(n, "arguments")
        if a is not None and a.type == "template_string":
            return self.mk(Call, n, self.expr(fn), [self.expr(a)], {}, "tag")
        args = self.args(a)
        if fn.type == "import" or fn.type == "identifier" and self.text(fn) == "require":
            if args and isinstance(args[0], Const) and isinstance(args[0].value, str):
                key = "require:" + args[0].value
                self.m.imports[key] = (args[0].value, None)
                return self.mk(Name, n, key)
        return self.mk(Call, n, self.expr(fn), args, {}, "")

    def e_new_expression(self, n):
        return self.mk(Call, n, self.expr(self.field(n, "constructor")), self.args(self.field(n, "arguments")), {}, "new")

    def e_binary_expression(self, n):
        return self.binary(n, self.text(self.field(n, "operator")), self.expr(self.field(n, "left")),
                           self.expr(self.field(n, "right")))

    def e_unary_expression(self, n):
        op, arg = self.text(self.field(n, "operator")), self.expr(self.field(n, "argument"))
        if op == "!":
            return self.mk(Not, n, arg)
        if op == "typeof":
            return self.mk(Call, n, self.mk(Name, n, "typeof"), [arg], {}, "")
        if op == "-" and isinstance(arg, Const) and isinstance(arg.value, (int, float)):
            return self.mk(Const, n, -arg.value)
        return self.mk(Bin, n, "u" + op, arg, arg)

    def e_update_expression(self, n):
        arg = self.expr(self.field(n, "argument"))
        return self.mk(Bin, n, "++", arg, arg)

    def e_ternary_expression(self, n):
        return self.mk(Cond, n, self.expr(self.field(n, "condition")), self.expr(self.field(n, "consequence")),
                       self.expr(self.field(n, "alternative")))

    def e_assignment_expression(self, n):
        return self.mk(Let, n, self.expr(self.field(n, "left")), self.value_named(self.field(n, "right"), self.field(n, "left")))

    def e_augmented_assignment_expression(self, n):
        s = self.augmented(n)
        return self.mk(Let, n, s.target, s.value)

    def e_sequence_expression(self, n):
        return self.mk(Other, n, [self.expr(c) for c in self.kids(n)])

    def e_object(self, n):
        items = []
        for c in self.kids(n):
            if c.type == "pair":
                key = self.field(c, "key")
                k = self.expr(key.named_children[0]) if key.type == "computed_property_name" else self.text(key).strip("'\"`")
                items.append((k, self.value_named(self.field(c, "value"), key)))
            elif c.type == "shorthand_property_identifier":
                items.append((self.text(c), self.mk(Name, c, self.text(c))))
            elif c.type == "spread_element":
                items.append((None, self.first_kid(c)))
            elif c.type == "method_definition":
                name = self.text(self.field(c, "name"))
                items.append((name, self.function(c, name)))
        return self.mk(Map, n, items)

    def e_array(self, n):
        return self.seq(n, "list")

    e_as_expression = e_satisfies_expression = e_non_null_expression = Builder.first_kid

    def e_type_assertion(self, n):
        return self.expr(self.kids(n)[-1])

    def e_yield_expression(self, n):
        return self.first_kid(n)

    # ---- JSX: chữ trong { } đã được React tự escape, chỉ dangerouslySetInnerHTML là không ----
    def e_jsx_attribute(self, n):
        kids = self.kids(n)
        value = self.expr(kids[-1]) if len(kids) > 1 else self.mk(Const, n, None)
        if self.text(kids[0]) == "dangerouslySetInnerHTML":
            return self.mk(Call, n, self.mk(Name, n, "dangerouslySetInnerHTML"), [value], {}, "")
        return self.mk(Other, n, [value])

    def e_jsx_text(self, n):
        return self.mk(Const, n, None)

    e_jsx_opening_element = e_jsx_element = e_jsx_self_closing_element = e_jsx_fragment = lambda self, n: self.mk(
        Call, n, self.mk(Name, n, "%jsx"), [self.expr(c) for c in self.kids(n) if c.type not in (
            "identifier", "member_expression", "jsx_closing_element")], {}, "")
    e_jsx_expression = Builder.first_kid

    def e_type_arguments(self, n):
        return self.mk(Const, n, None)

    e_type_annotation = e_predefined_type = e_type_identifier = e_type_arguments


class TypeScript(JavaScript):
    lang = "typescript"


class Tsx(JavaScript):
    lang = "tsx"
