"""PHP: cây tree-sitter sang IR. Biến giữ dấu $ trong tên để không lẫn với hàm và lớp."""
import re

from ..ir import (Assign, Attr, Bin, Bool, Call, ClassRef, Cls, Cmp, Concat, Cond, Const, Eval, If, Index, Lambda, Let, Loop, Map, Name,
                  Not, Other, Param, Raise, Return, Seq, Star, Try)
from .base import Builder

# Hàm chuỗi của PHP viết lại thành dạng gọi trên đối tượng mà bộ phân tích đã hiểu: tên -> (vị trí của chuỗi, tên chung)
_METHOD = {"str_starts_with": (0, "startsWith"), "str_contains": (0, "contains"), "ctype_digit": (0, "isdigit"), "is_numeric": (0, "isdigit"),
           "is_int": (0, "isdigit"), "ctype_alnum": (0, "isalnum"), "ctype_alpha": (0, "isalpha"), "str_replace": (2, "replaceAll"),
           "implode": (0, "join"), "join": (0, "join")}
_INT = {"int", "integer", "float", "double", "bool", "boolean"}


class Php(Builder):
    lang = "php"
    skip = Builder.skip | {"text", "php_tag", "php_end_tag", "text_interpolation", "attribute_list"}
    blocks = frozenset({"program", "compound_statement", "colon_block"})

    # ---- file ----
    def s_namespace_definition(self, n):
        name, body = self.field(n, "name"), self.field(n, "body")
        self.m.namespace = self.m.namespace or (self.text(name) if name else "")
        return self.block(body)

    def s_namespace_use_declaration(self, n):
        prefix = next((self.text(c) + "\\" for c in self.kids(n) if c.type == "namespace_name"), "")
        box = self.field(n, "body") or n
        for c in self.kids(box):
            if c.type == "namespace_use_clause":
                alias = self.field(c, "alias")
                full = (prefix + self.text(next(k for k in self.kids(c)))).lstrip("\\")
                space, _, name = full.rpartition("\\")
                self.m.imports[self.text(alias) if alias else name] = (space, name)
        return []

    # ---- lớp ----
    def s_class_declaration(self, n):
        node = self.field(n, "name")
        return [self.mk(Assign, node, self.mk(Name, node, self.text(node)), self.klass(n, self.text(node)), False)]

    s_trait_declaration = s_enum_declaration = s_interface_declaration = s_class_declaration

    def klass(self, n, name: str):
        bases = [self.last(x) for c in n.children if c.type in ("base_clause", "class_interface_clause") for x in self.kids(c)]
        if n.type == "enum_declaration":
            bases.insert(0, "%enum")
        if n.type == "interface_declaration":
            bases.insert(0, "%interface")
        c = Cls(".".join([*self.scope, name]), name, bases, n.start_point[0] + 1, n.end_point[0] + 1, decorators=self.marks(n))
        self.m.classes[c.qual] = c
        scope, outer = self.scope, self.cls
        self.scope, self.cls = [*scope, name], c.qual
        for m in self.kids(self.field(n, "body")):
            if m.type == "method_declaration" and self.field(m, "body") is not None:
                key = self.text(self.field(m, "name"))
                key = "constructor" if key == "__construct" else key
                f = self.function(m, key)
                c.methods[key] = f.qual
                if key == "constructor":
                    c.ctor_params = f.params
            elif m.type == "property_declaration":
                kind = self.field(m, "type")
                for p in self.kids(m):
                    if p.type == "property_element":
                        value = self.field(p, "default_value")
                        c.attrs[self.text(self.field(p, "name")).lstrip("$")] = self.expr(value) if value is not None else self.call(
                            p, "%typed", self.mk(Const, p, self.text(kind) if kind else ""))
            elif m.type == "const_declaration":
                for p in self.kids(m):
                    if p.type == "const_element":
                        c.attrs[self.text(self.kids(p)[0])] = self.expr(self.kids(p)[-1])
            elif m.type == "use_declaration":
                c.bases += [self.last(x) for x in self.kids(m) if x.type in ("name", "qualified_name")]
        self.scope, self.cls = scope, outer
        return self.mk(ClassRef, n, c.qual)

    def marks(self, n) -> list:
        out = []
        for box in n.children:
            for a in self.each(box, "attribute") if box.type == "attribute_list" else ():
                args, kwargs = self.arguments(self.field(a, "parameters"))
                out.append(self.mk(Call, a, self.mk(Name, a, self.last(self.kids(a)[0])), args, kwargs, ""))
        return out

    def each(self, n, kind):
        for c in n.named_children:
            if c.type == kind:
                yield c
            else:
                yield from self.each(c, kind)

    def function(self, n, name: str):
        params, own = [], []
        for p in self.kids(self.field(n, "parameters")) if self.field(n, "parameters") else []:
            if not p.type.endswith("_parameter"):
                continue
            pname, kind, default = self.field(p, "name"), self.field(p, "type"), self.field(p, "default_value")
            params.append(Param(self.text(pname).lstrip("&."), self.expr(default) if default else None, self.text(kind) if kind else "", None,
                                self.marks(p), p.type == "variadic_parameter"))
            if p.type == "property_promotion_parameter":
                own.append(pname)
        body = self.field(n, "body")

        def make():
            out = [self.mk(Assign, p, self.mk(Attr, p, self.mk(Name, p, "this"), self.text(p).lstrip("$")), self.expr(p), False) for p in own]
            if body is None:
                return out
            return out + self.block(body) if body.type == "compound_statement" else [*out, self.mk(Return, body, self.expr(body))]
        kind = "method" if self.cls else "function" if n.type == "function_definition" else "lambda"
        return self.add_func(n, name, params, make, kind, self.marks(n))

    def s_function_definition(self, n):
        node = self.field(n, "name")
        f = self.function(n, self.text(node))
        return [self.mk(Assign, node, self.mk(Name, node, f.name), self.mk(Lambda, n, f.qual), False)]

    def e_anonymous_function(self, n):
        return self.mk(Lambda, n, self.function(n, f"hàm@{n.start_point[0] + 1}").qual)

    e_arrow_function = e_anonymous_function

    # ---- câu lệnh ----
    def s_expression_statement(self, n):
        kids = self.kids(n)
        if not kids:
            return []
        c = kids[0]
        if self.src[max(0, n.start_byte - 24):n.start_byte].rstrip().endswith(b"<?="):
            return self.echo(n, c)
        if c.type in ("assignment_expression", "augmented_assignment_expression", "reference_assignment_expression"):
            v = self.expr(c)
            return [self.mk(Assign, c, v.target, v.value, c.type.startswith("augmented"))]
        if c.type == "function_call_expression" and self.text(self.field(c, "function")).lower() in ("die", "exit"):
            args = self.kids(self.field(c, "arguments"))
            return self.leave(n, self.kids(args[0])[0] if args else None)
        if c.type == "function_call_expression" and self.text(self.field(c, "function")) == "define":
            args, _ = self.arguments(self.field(c, "arguments"))
            if len(args) > 1 and isinstance(args[0], Const):
                return [self.mk(Assign, c, self.mk(Name, c, str(args[0].value)), args[1], False)]
        if c.type == "throw_expression":
            return [self.mk(Raise, c, self.first_kid(c))]
        if c.type.startswith(("require", "include")) and not self.scope:
            path = self.file_of(c)
            if path:
                self.m.stars.append(path)
        return [self.mk(Eval, c, self.expr(c))]

    def leave(self, n, value) -> list:
        """exit("..."): in chuỗi ra trang rồi dừng."""
        out = self.echo(n, value) if value is not None else []
        return [*out, self.mk(Eval, n, self.call(n, "exit"))]

    def s_exit_statement(self, n):
        kids = self.kids(n)
        return self.leave(n, kids[0] if kids else None)

    def echo(self, n, value) -> list:
        items = self.kids(value) if value.type == "sequence_expression" else [value]
        return [self.mk(Eval, v, self.call(v, "echo", self.expr(v))) for v in items]

    def s_echo_statement(self, n):
        return self.echo(n, self.kids(n)[0])

    def e_print_intrinsic(self, n):
        return self.call(n, "echo", self.first_kid(n))

    def file_of(self, n) -> str:
        """Tên file viết sẵn trong require, bỏ phần __DIR__."""
        texts = [self.string(c) for c in self.each(n, "string")] + [self.string(c) for c in self.each(n, "encapsed_string")]
        holes = any(True for _ in self.each(n, "variable_name"))
        return "" if holes else "".join(texts).lstrip("/")

    def s_if_statement(self, n):
        orelse = []
        for alt in reversed(n.children_by_field_name("alternative")):
            body = self.block(self.field(alt, "body"))
            orelse = body if alt.type == "else_clause" else [self.mk(If, alt, self.expr(self.field(alt, "condition")), body, orelse)]
        return [self.mk(If, n, self.expr(self.field(n, "condition")), self.block(self.field(n, "body")), orelse)]

    def s_while_statement(self, n):
        return [self.mk(Loop, n, None, None, self.expr(self.field(n, "condition")), self.block(self.field(n, "body")))]

    s_do_statement = s_while_statement

    def s_for_statement(self, n):
        init, step, cond = self.field(n, "initialize"), self.field(n, "update"), self.field(n, "condition")
        body = self.block(self.field(n, "body"))
        if step is not None:
            body.append(self.mk(Eval, step, self.expr(step)))
        return [*([self.mk(Eval, init, self.expr(init))] if init is not None else []),
                self.mk(Loop, n, None, None, self.expr(cond) if cond is not None else None, body)]

    def s_foreach_statement(self, n):
        kids = self.kids(n)
        target, extra, source = kids[1], [], self.expr(kids[0])
        if target.type == "pair":
            key, target = self.kids(target)[0], self.kids(target)[-1]
            extra = [self.mk(Assign, key, self.expr(key), self.mk(Call, key, self.mk(Attr, key, source, "keys"), [], {}, ""), False)]
        if target.type == "by_ref":
            target = self.kids(target)[0]
        return [self.mk(Loop, n, self.expr(target), source, None, extra + self.block(self.field(n, "body")))]

    def s_try_statement(self, n):
        handlers = [self.block(self.field(c, "body")) for c in self.kids(n) if c.type == "catch_clause"]
        final = next((c for c in self.kids(n) if c.type == "finally_clause"), None)
        return [self.mk(Try, n, self.block(self.field(n, "body")), handlers, self.block(self.field(final, "body")) if final else [])]

    def s_switch_statement(self, n):
        arms = []
        for c in self.kids(self.field(n, "body")):
            value, body = self.field(c, "value"), []
            for s in self.kids(c):
                if s != value:
                    body += self.stmt(s)
            arms.append(([self.expr(value)] if value is not None else None, body))
        return self.cases(n, self.expr(self.field(n, "condition")), arms)

    def s_const_declaration(self, n):
        return [self.mk(Assign, c, self.mk(Name, c, self.text(self.kids(c)[0])), self.expr(self.kids(c)[-1]), False)
                for c in self.kids(n) if c.type == "const_element"]

    def s_unset_statement(self, n):
        return []

    s_global_declaration = s_goto_statement = s_named_label_statement = s_declare_statement = s_unset_statement

    def s_function_static_declaration(self, n):
        out = []
        for c in self.kids(n):
            name, value = self.field(c, "name"), self.field(c, "value")
            if name is not None:
                out.append(self.mk(Assign, c, self.expr(name), self.expr(value) if value is not None else self.mk(Const, c, None), False))
        return out

    # ---- biểu thức ----
    def last(self, n) -> str:
        return self.text(n).rsplit("\\", 1)[-1]

    def e_variable_name(self, n):
        t = self.text(n)
        return self.mk(Name, n, "this" if t == "$this" else t if t.startswith("$") else "$" + t)

    def e_dynamic_variable_name(self, n):
        kid = self.kids(n)[0]
        return self.mk(Name, n, "$" + self.text(kid)) if kid.type == "name" else self.mk(Other, n, [self.expr(kid)])

    def e_name(self, n):
        return self.mk(Name, n, self.last(n))

    e_qualified_name = e_relative_name = e_name

    def e_relative_scope(self, n):
        return self.mk(Name, n, "this")

    def string(self, n) -> str:
        t = self.text(n)
        return t[1:-1].replace("\\'", "'").replace("\\\\", "\\") if t[:1] == "'" else self.unescape(t[1:-1])

    def e_string(self, n):
        return self.mk(Const, n, self.string(n))

    def e_encapsed_string(self, n):
        parts = []
        for c in self.kids(n):
            if c.type in ("string_content", "escape_sequence"):
                parts.append(self.mk(Const, c, self.unescape(self.text(c))))
            else:
                parts.append(self.expr(c))
        if all(isinstance(p, Const) for p in parts):
            return self.mk(Const, n, "".join(str(p.value) for p in parts))
        return self.mk(Concat, n, parts, "f")

    e_heredoc_body = e_encapsed_string

    def e_heredoc(self, n):
        body = self.field(n, "value")
        return self.expr(body) if body is not None else self.mk(Const, n, "")

    def e_nowdoc(self, n):
        body = self.field(n, "value")
        return self.mk(Const, n, self.text(body).strip("\n") if body is not None else "")

    def e_shell_command_expression(self, n):
        return self.call(n, "shell_exec", self.e_encapsed_string(n))

    e_integer = e_float = Builder.number

    def e_boolean(self, n):
        return self.mk(Const, n, self.text(n).lower() == "true")

    def e_null(self, n):
        return self.mk(Const, n, None)

    def e_member_access_expression(self, n):
        name, obj = self.field(n, "name"), self.expr(self.field(n, "object"))
        return self.mk(Attr, n, obj, self.text(name)) if name.type == "name" else self.mk(Index, n, obj, self.expr(name))

    e_nullsafe_member_access_expression = e_member_access_expression

    def e_scoped_property_access_expression(self, n):
        return self.mk(Attr, n, self.expr(self.field(n, "scope")), self.text(self.field(n, "name")).lstrip("$"))

    def e_class_constant_access_expression(self, n):
        scope, name = n.named_children[0], self.text(n.named_children[-1])
        return self.expr(scope) if name == "class" else self.mk(Attr, n, self.expr(scope), name)

    def e_subscript_expression(self, n):
        kids = self.kids(n)
        obj = self.expr(kids[0])
        if len(kids) < 2:                   # $a[] = x
            return self.mk(Index, n, obj, self.call(n, "%next"))
        key = self.mk(Const, kids[1], self.text(kids[1])) if kids[1].type == "name" else self.expr(kids[1])
        return self.mk(Index, n, obj, key)

    def e_assignment_expression(self, n):
        return self.mk(Let, n, self.expr(self.field(n, "left")), self.expr(self.field(n, "right")))

    e_reference_assignment_expression = e_assignment_expression

    def e_augmented_assignment_expression(self, n):
        left, right = self.expr(self.field(n, "left")), self.expr(self.field(n, "right"))
        return self.mk(Let, n, left, self.binary(n, self.text(self.field(n, "operator"))[:-1], left, right, "."))

    def e_list_literal(self, n):
        return self.seq(n, "tuple")

    def e_array_creation_expression(self, n):
        items = [self.kids(c) for c in self.kids(n)]
        if any(len(k) == 2 for k in items):
            out = []
            for k in items:
                key = self.expr(k[0]) if len(k) == 2 else None
                out.append((str(key.value) if isinstance(key, Const) else key, self.expr(k[-1])) if key is not None else (None, self.expr(k[-1])))
            return self.mk(Map, n, out)
        return self.mk(Seq, n, [self.mk(Star, k[0], self.first_kid(k[0])) if k[0].type == "variadic_unpacking" else self.expr(k[0])
                                for k in items if k], "list")

    def e_binary_expression(self, n):
        op = self.text(self.field(n, "operator")).lower()
        left, right = self.field(n, "left"), self.field(n, "right")
        for a, b in ((left, right), (right, left)):         # strpos($p, $goc) === 0, strpos($s, '..') !== false
            if a.type == "function_call_expression" and self.text(self.field(a, "function")) in ("strpos", "stripos", "strncmp"):
                want, args = self.text(b).lower(), self.arguments(self.field(a, "arguments"))[0]
                if want in ("0", "false") and len(args) > 1 and op in ("===", "==", "!==", "!="):
                    test = self.mk(Call, n, self.mk(Attr, n, args[0], "startsWith" if want == "0" else "contains"), [args[1]], {}, "")
                    return test if (op[0] == "=") == (want == "0") else self.mk(Not, n, test)
        return self.binary(n, op, self.expr(left), self.expr(right), ".")

    def e_unary_op_expression(self, n):
        op, arg = self.text(n.children[0]), self.expr(self.field(n, "argument"))
        if op == "!":
            return self.mk(Not, n, arg)
        if op == "-" and isinstance(arg, Const) and isinstance(arg.value, (int, float)):
            return self.mk(Const, n, -arg.value)
        return self.mk(Bin, n, "u" + op, arg, arg)

    def e_update_expression(self, n):
        arg = self.expr(self.field(n, "argument"))
        return self.mk(Bin, n, "++", arg, arg)

    def e_error_suppression_expression(self, n):
        return self.first_kid(n)

    e_clone_expression = e_by_ref = e_argument = e_error_suppression_expression

    def e_conditional_expression(self, n):
        test, other = self.expr(self.field(n, "condition")), self.expr(self.field(n, "alternative"))
        body = self.field(n, "body")
        return self.mk(Cond, n, test, self.expr(body), other) if body is not None else self.mk(Bool, n, "or", [test, other])

    def e_cast_expression(self, n):
        value = self.expr(self.field(n, "value"))
        return self.call(n, "intval", value) if self.text(self.field(n, "type")).lower() in _INT else value

    def e_match_expression(self, n):
        cond, arms = self.expr(self.field(n, "condition")), []
        for c in self.kids(self.field(n, "body")):
            box = self.field(c, "conditional_expressions")
            arms.append(([self.expr(k) for k in self.kids(box)] if box is not None else None, self.expr(self.field(c, "return_expression"))))
        return self.choose(n, cond, arms)

    def e_throw_expression(self, n):
        return self.call(n, "%throw")

    def include(self, n):
        value = self.first_kid(n)
        return self.call(n, "include", value)

    e_include_expression = e_include_once_expression = e_require_expression = e_require_once_expression = include

    def e_object_creation_expression(self, n):
        kids = self.kids(n)
        if kids and kids[0].type == "anonymous_class":
            return self.mk(Call, n, self.klass(kids[0], f"lớp@{n.start_point[0] + 1}"), [], {}, "new")
        box = next((c for c in kids if c.type == "arguments"), None)
        args, kwargs = self.arguments(box)
        return self.mk(Call, n, self.expr(kids[0]), args, kwargs, "new")

    def arguments(self, box):
        args, kwargs = [], {}
        for c in self.kids(box) if box is not None else []:
            kids = self.kids(c)
            if not kids:
                continue
            if self.field(c, "name") is not None and len(kids) > 1:
                kwargs["$" + self.text(self.field(c, "name"))] = self.expr(kids[-1])
            elif kids[0].type == "variadic_unpacking":
                args.append(self.mk(Star, c, self.first_kid(kids[0])))
            else:
                args.append(self.expr(kids[-1]))
        return args, kwargs

    def e_member_call_expression(self, n):
        name = self.field(n, "name")
        args, kwargs = self.arguments(self.field(n, "arguments"))
        obj = self.expr(self.field(n, "object"))
        if name.type != "name":
            return self.mk(Other, n, [obj, self.expr(name), *args])
        return self.mk(Call, n, self.mk(Attr, n, obj, self.text(name)), args, kwargs, "")

    e_nullsafe_member_call_expression = e_member_call_expression

    def e_scoped_call_expression(self, n):
        args, kwargs = self.arguments(self.field(n, "arguments"))
        return self.mk(Call, n, self.mk(Attr, n, self.expr(self.field(n, "scope")), self.text(self.field(n, "name"))), args, kwargs, "")

    def e_function_call_expression(self, n):
        node = self.field(n, "function")
        args, kwargs = self.arguments(self.field(n, "arguments"))
        name = self.last(node).lower() if node.type in ("name", "qualified_name", "relative_name") else ""
        if name == "isset" and args:
            out = None
            for a in args:
                if isinstance(a, Index) and not isinstance(a.key, Const):
                    test = self.mk(Cmp, n, "in", a.key, a.obj)
                else:
                    test = self.mk(Cmp, n, "is not", a, self.mk(Const, n, None))
                out = self.mk(Bool, n, "and", [out, test]) if out else test
            return out
        if name in ("empty", "is_null") and args:
            return self.mk(Not, n, args[0])
        if name in ("in_array", "array_key_exists") and len(args) > 1:
            return self.mk(Cmp, n, "in", args[0], args[1])
        if name in ("sprintf", "vsprintf") and args:
            return self.printf(n, args[0], args[1:])
        if name == "printf" and args:
            return self.call(n, "echo", self.printf(n, args[0], args[1:]))
        if name == "preg_match" and len(args) > 1:
            return self.mk(Call, n, self.mk(Attr, n, self.mk(Name, n, "re"), "search"), [self.bare(args[0]), args[1]], {}, "")
        if name == "preg_replace" and len(args) > 2:
            return self.mk(Call, n, self.mk(Attr, n, self.mk(Name, n, "re"), "sub"), [self.bare(args[0]), args[1], args[2]], {}, "")
        if name == "filter_var" and len(args) > 1 and re.search(r"FILTER_VALIDATE_(INT|FLOAT|BOOL)", self.text(n)):
            return self.call(n, "intval", args[0])
        if name in _METHOD and len(args) > _METHOD[name][0]:
            at, method = _METHOD[name]
            return self.mk(Call, n, self.mk(Attr, n, args[at], method), args[:at] + args[at + 1:], {}, "")
        return self.mk(Call, n, self.mk(Name, node, name) if name in ("die", "exit") else self.expr(node), args, kwargs, "")

    def bare(self, node):
        """Bỏ dấu bao và cờ của biểu thức chính quy: /^a$/i thành ^a$."""
        if not isinstance(node, Const) or not isinstance(node.value, str) or len(node.value) < 2:
            return node
        close = {"(": ")", "{": "}", "[": "]", "<": ">"}.get(node.value[0], node.value[0])
        end = node.value.rfind(close)
        body, flags = node.value[1:end], node.value[end + 1:]
        if "x" in flags or "m" in flags and "$" in body:
            return self.mk(Other, node, [])
        return self.mk(Const, node, f"(?i:{body})" if "i" in flags else body)
