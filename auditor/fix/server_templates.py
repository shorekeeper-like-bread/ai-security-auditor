"""Khuôn vá cho Java, PHP, C#. Chỗ lỗi tìm bằng IR, câu lệnh bao ngoài và kiểu khai báo tìm bằng cây cú pháp."""
import json
import re
from dataclasses import dataclass

from ..index import ir, parse
from ..index.tables import snake
from .templates import _PART_OF_CMD, Fix, Maker, _Stop

_BLOCKS = {"block", "program", "compound_statement", "compilation_unit", "constructor_body", "colon_block", "global_statement"}
_CROSS = {"lambda_expression", "arrow_function", "arrow_expression_clause", "else_clause", "else_if_clause"}
_MAYBE = {"conditional_expression", "ternary_expression", "binary_expression", "switch_expression", "match_expression", "conditional_access_expression"}
_LOOPS = {"while_statement", "do_statement", "for_statement"}
_WORDS = {"return", "new", "in", "out", "ref", "is", "as", "var", "await", "case", "else", "final", "readonly", "static", "throw", "params", "echo"}
_BUILTIN = {"dir", "type", "copy", "del", "move", "ren", "md", "rd", "start", "cd", "set", "ver", "vol", "echo", "source", "export"}   # lệnh có sẵn của shell
_SHELLS = re.compile(r"(?:.*[/\\])?(?:sh|bash|cmd|cmd\.exe|powershell|powershell\.exe|pwsh)$", re.I)
_SQL_NOTE = "Câu SQL giờ là chuỗi cố định, dữ liệu đi riêng qua tham số ràng buộc nên không thể trở thành lệnh."
_LOOSE_NOTE = " Giá trị đang được gửi dưới dạng chữ: nếu cột là số và cơ sở dữ liệu là PostgreSQL thì hãy đổi nó sang số trước."
_CMD_NOTE = ("Chương trình được gọi bằng danh sách đối số, không qua shell, nên ký tự đặc biệt không tạo ra lệnh mới. "
             "Giá trị bắt đầu bằng dấu gạch ngang vẫn có thể bị hiểu là tùy chọn của chương trình đó.")
_XSS_NOTE = "Mọi giá trị chèn vào HTML đều được đổi ký tự đặc biệt trước, nên trình duyệt hiện chúng dưới dạng chữ."
_PATH_NOTE = "Đường dẫn được đưa về dạng tuyệt đối rồi kiểm tra còn nằm trong thư mục gốc. Ra ngoài thì từ chối."


@dataclass
class Place:
    node: object        # câu lệnh trong cây cú pháp
    start: int          # đầu dòng
    pad: str


class Server(Maker):
    plus = "+"
    fix_jwt = fix_cors = fix_debug = fix_authn = None

    def __init__(self, project, engine, finding):
        super().__init__(project, engine, finding)
        self.root = parse.parse(self.file.lang, self.file.text).root_node
        self.loose = False
        two = re.search(r"^  [^\s*]", self.file.text, re.M)
        self.unit = "\t" if re.search(r"^\t", self.file.text, re.M) else "  " if two else "    "

    # ---- cây cú pháp ----
    def text(self, n) -> str:
        return self.data[n.start_byte:n.end_byte].decode("utf-8", "replace")

    def at(self, node):
        n = self.root.descendant_for_byte_range(node.a, node.b)
        while n.parent is not None and (n.parent.start_byte, n.parent.end_byte) == (n.start_byte, n.end_byte):
            n = n.parent
        return n

    def inside(self, n):
        todo = [n]
        while todo:
            x = todo.pop()
            yield x
            todo.extend(reversed(x.named_children))

    def body(self):
        return self.root.descendant_for_byte_range(self.fn.a, self.fn.b)

    def place(self, node) -> Place:
        """Câu lệnh chứa node, đứng riêng một dòng trong một khối, để chèn thêm câu lệnh trước hoặc sau."""
        n = self.at(node)
        while n.parent is not None:
            if n.type in _CROSS or n.parent.type in _MAYBE and self.maybe(n):
                raise _Stop
            whole = n.type.endswith("_statement") or n.type == "local_variable_declaration"
            if n.parent.type in _BLOCKS and whole and n.type != "global_statement":
                break
            if whole:                       # nhánh không có ngoặc: chèn thêm dòng sẽ đổi ý nghĩa
                raise _Stop
            n = n.parent
        if n.parent is None or n.type in _LOOPS:
            raise _Stop
        start = self.data.rfind(b"\n", 0, n.start_byte) + 1
        pad = self.data[start:n.start_byte].decode("utf-8", "replace")
        if pad.strip():
            raise _Stop
        return Place(n, start, pad)

    def maybe(self, n) -> bool:
        """n chỉ chạy khi vế trước cho phép (sau &&, ||, ??, ?:). Dời nó lên trước câu lệnh thì nó sẽ luôn chạy."""
        op = n.parent.child_by_field_name("operator")
        if n.parent.type == "binary_expression" and op is not None and self.text(op).lower() not in ("&&", "||", "??", "and", "or"):
            return False
        return n.start_byte != n.parent.start_byte

    def before(self, p: Place, lines: list[str]) -> None:
        self.put((p.start, p.start), "".join(f"{p.pad}{x}\n" for x in lines))

    def after(self, p: Place, lines: list[str]) -> None:
        end = self.data.find(b"\n", p.node.end_byte)
        end = len(self.data) if end < 0 else end
        if self.data[p.node.end_byte:end].strip():
            raise _Stop
        self.put((end, end), "".join(f"\n{p.pad}{x}" for x in lines))

    def opening(self, p: Place, block, lines: list[str]) -> None:
        """Chèn vào đầu khối { } của câu lệnh p."""
        at = block.start_byte + 1
        if block.type not in _BLOCKS or self.data[at:at + 1] not in (b"\n", b"\r"):
            raise _Stop
        self.put((at, at), "".join(f"\n{p.pad}{self.unit}{x}" for x in lines))

    def type_of(self, node) -> str:
        """Kiểu khai báo của biến, trường hoặc tham số. Rỗng khi không thấy."""
        name = node.id if isinstance(node, ir.Name) else node.name if isinstance(node, ir.Attr) and getattr(node.obj, "id", "") == "this" else ""
        if not name:
            return ""
        own = self.data[self.fn.a:self.fn.b].decode("utf-8", "replace")
        for text in (own, self.file.text):
            if m := re.search(rf"\bvar\s+{re.escape(name)}\s*=\s*new\s+([\w.]+)", text):
                return m.group(1).rsplit(".", 1)[-1]
            for m in re.finditer(rf"([\w.]+(?:<[^;=()]*>)?(?:\[\])?)\??\s+{re.escape(name)}\s*(?==[^=]|[;,):]|$)", text, re.M):
                if m.group(1) not in _WORDS:
                    return m.group(1).rsplit(".", 1)[-1] if "<" not in m.group(1) else m.group(1)
        return ""

    # ---- viết mã ----
    def lit(self, text: str, like: str = "") -> str:
        return json.dumps(text, ensure_ascii=False)

    def atom(self, node) -> str:
        """Mã nguồn của một biểu thức, thêm ngoặc khi cần để nối chuỗi không đổi thứ tự tính."""
        code = self.src(node)
        return code if isinstance(node, (ir.Name, ir.Attr, ir.Call, ir.Index, ir.Const)) else f"({code})"

    def template(self, pieces: list, like: str = "") -> str:
        pieces = [p for p in self._glue(pieces) if p != ""]
        if not pieces:
            return self.lit("")
        if len(pieces) == 1 and not isinstance(pieces[0], str):
            return self.src(pieces[0])
        out = [self.lit(p) if isinstance(p, str) else self.atom(p) for p in pieces]
        if self.plus == "+" and len(pieces) > 1 and not any(isinstance(p, str) for p in pieces[:2]):
            out.insert(0, '""')
        return f" {self.plus} ".join(out)

    def constant(self, node) -> bool:
        if isinstance(node, ir.Const):
            return True
        name = node.id if isinstance(node, ir.Name) else node.name if isinstance(node, ir.Attr) and isinstance(node.obj, ir.Name) else ""
        if not name or isinstance(node, ir.Name) and name in {p.name for p in self.fn.params}:
            return False
        if isinstance(node, ir.Attr) and node.obj.id not in ("this", "self", "static") and node.obj.id not in self.file.module.classes:
            return False
        fixed = re.search(rf"(?:\bfinal\b|\bconst\b|\breadonly\b)[^;=(){{}}]*\b{re.escape(name)}\s*=\s*[^;]*;", self.file.text)
        owner = next((c for c in self.file.module.classes.values() if name in c.attrs), None)
        return bool(fixed and owner and isinstance(owner.attrs[name], ir.Const) and isinstance(owner.attrs[name].value, (str, int)))

    def sql(self, node, mark: str, change=lambda text: text, beside: bool = False):
        """(biểu thức cần thay, câu SQL mới, các tham số, có phải biến đã gán trước không). mark là mẫu thay cho $1, $2...
        beside: câu SQL được phép có sẵn dấu ?, bên gọi tự lo thứ tự."""
        expr, assign = self.assigned(node)
        if not isinstance(expr, ir.Concat):
            raise _Stop
        pieces = [x.value if isinstance(x, ir.Const) and isinstance(x.value, str) else x for x in self.flat(expr)]
        fixed = "".join(x for x in pieces if isinstance(x, str))
        if re.search(r"\$\d", fixed) or "?" in fixed and not beside:
            raise _Stop
        self.tag = next(t for t in ("p", "v", "arg", "") if not re.search(rf"@{t}\d", fixed, re.I))
        if not self.tag:
            raise _Stop
        mark = mark.replace("@p", "@" + self.tag)
        self.loose = any(isinstance(a, str) and re.search(r"[=<>]\s*$", a) and not isinstance(b, str) and not self.constant(b)
                         for a, b in zip(pieces, pieces[1:]))
        sql, params = self.bind([change(x) if isinstance(x, str) else x for x in pieces], "$", [])
        shape = "".join(x if isinstance(x, str) else "x" for x in sql)
        if not params or re.search(r"\b(limit|offset|top)\s*\(?\s*\$\d", shape, re.I):    # LIMIT không nhận tham số dạng chữ
            raise _Stop
        self.shape = shape
        self.first_word = re.match(r"[\s(]*(\w*)", shape).group(1).lower()
        new = self.template([re.sub(r"\$(\d+)", lambda m: mark.format(int(m.group(1)), i=int(m.group(1)) - 1), x) if isinstance(x, str) else x
                             for x in sql])
        return expr, new, params, assign is not None

    def sql_done(self) -> Fix:
        return self.done(_SQL_NOTE + (_LOOSE_NOTE if self.loose and self.plus == "+" else ""))

    def argv(self, node, skip: str = "") -> list[str]:
        """Câu lệnh thành các đối số, bỏ cờ /c hoặc -c ở đầu nếu skip."""
        words = self.words(self.assigned(node)[0])
        if skip and words and words[0].strip("\"'").lower() == skip:
            words = words[1:]
        if not words or words[0][:1] not in "\"'" or words[0].strip("\"'").lower() in _BUILTIN:
            raise _Stop
        return words

    def escape_in(self, node, wrap) -> None:
        """Bọc wrap(mã) quanh từng mảnh chứa dữ liệu người dùng, sửa tại chỗ."""
        dirty = [x for x in self.flat(self.assigned(node)[0]) if not self.constant(x) and self.dirty(x)]
        if not dirty or len(dirty) > 8 or any(isinstance(x, (ir.Cond, ir.Bool)) for x in dirty):
            raise _Stop
        for x in dirty:
            self.plain(x)
            self.put(x, wrap(x))

    def fix_deser(self) -> Fix:
        raise _Stop

    def fix_idor(self) -> Fix:
        raise _Stop


# ================= Java =================
class JavaMaker(Server):
    def need_type(self, space: str, name: str) -> None:
        old = self.imports.get(name)
        if old and old[0] != space:
            raise _Stop
        if not old and not re.search(rf"^import\s+{re.escape(space)}\.\*\s*;", self.file.text, re.M):
            self.need(f"import {space}.{name};", "java")

    def is_text(self, code: str) -> bool:
        return '"' in code and not code.endswith(")") or self.type_of(ir.Name(0, 0, 0, code)) == "String" or bool(
            re.search(r"\.(getParameter|getHeader|toString|trim)\([^()]*\)$", code))

    def sets(self, name: str, params: list[str], spots: list[int] | None = None) -> list[str]:
        return [f"{name}.{'setString' if self.is_text(p) else 'setObject'}({i}, {p});" for i, p in zip(spots or range(1, len(params) + 1), params)]

    def renumber(self, name: str) -> list[int]:
        """Câu SQL đã có sẵn dấu ?: đánh số lại các lời gọi setXxx(1, ...) cũ, trả vị trí của các tham số mới."""
        if re.search(r"'[^']*\?[^']*'", self.shape):
            raise _Stop
        marks = re.findall(r"\?|\$\d+", self.shape)
        old = [i for i, m in enumerate(marks, 1) if m == "?"]
        if old:
            body = self.data[self.fn.a:self.fn.b]
            calls = list(re.finditer(rb"\b" + re.escape(name.encode()) + rb"\s*\.\s*set\w+\(\s*(\d+)\s*,", body))
            if sorted(int(c.group(1)) for c in calls) != list(range(1, len(old) + 1)) or re.search(rb"\bclearParameters\b", body):
                raise _Stop                     # gán bằng biến đếm, gán hai lần, gán ở hàm khác: không chắc thứ tự
            for c in calls:
                if old[int(c.group(1)) - 1] != int(c.group(1)):
                    self.put((self.fn.a + c.start(1), self.fn.a + c.end(1)), str(old[int(c.group(1)) - 1]))
        return [i for i, m in enumerate(marks, 1) if m != "?"]

    def fix_sqli(self) -> Fix:
        call = self.sink_call()
        if not isinstance(call.func, ir.Attr) or not call.args:
            raise _Stop
        name, owner = call.func.name, self.type_of(call.func.obj)
        if name in ("createQuery", "createNativeQuery"):
            expr, new, params, _ = self.sql(call.args[0], "?{0}")
            self.put(expr, new)
            self.put((call.b, call.b), "".join(f".setParameter({i}, {p})" for i, p in enumerate(params, 1)))
        elif name == "prepareStatement":
            self.prepared(call)
        elif owner in ("JdbcTemplate", "JdbcOperations"):
            rest = [self.at(x).type for x in call.args[1:]]
            if name in ("execute", "batchUpdate") or len(rest) > 1 or rest and rest[0] not in (
                    "class_literal", "type_identifier", "scoped_type_identifier", "object_creation_expression", "lambda_expression", "method_reference", "field_access"):
                if not (len(rest) == 1 and re.search(r"mapper|extractor|handler", self.src(call.args[1]), re.I)):
                    raise _Stop
            expr, new, params, _ = self.sql(call.args[0], "?")
            self.put(expr, new)
            end = self.at(call).child_by_field_name("arguments").end_byte - 1
            self.put((end, end), ", " + ", ".join(params))
        elif owner == "Statement" and name in ("executeQuery", "executeUpdate", "execute") and len(call.args) == 1:
            self.plain_statement(call)
        else:
            raise _Stop
        return self.sql_done()

    def prepared(self, call) -> None:
        expr, new, params, _ = self.sql(call.args[0], "?", beside=True)
        p, holder = self.place(call), self.at(call).parent
        if holder.type not in ("variable_declarator", "resource") or len(call.args) != 1:
            raise _Stop
        self.put(expr, new)
        name = self.text(holder.child_by_field_name("name"))
        lines = self.sets(name, params, self.renumber(name))
        if holder.type == "resource":
            if holder.parent.named_children[-1] != holder:
                raise _Stop
            self.opening(p, p.node.child_by_field_name("body"), lines)
        else:
            self.after(p, lines)

    def plain_statement(self, call) -> None:
        """Statement thành PreparedStatement, chỉ khi biến đó chạy đúng một câu lệnh."""
        if not isinstance(call.func.obj, ir.Name):
            raise _Stop
        name = call.func.obj.id
        found = [n for n in self.inside(self.body()) if n.type in ("variable_declarator", "resource") and n.child_by_field_name("name") is not None
                 and self.text(n.child_by_field_name("name")) == name]
        if len(found) != 1 or found[0].child_by_field_name("value") is None:
            raise _Stop
        decl = found[0]
        value = decl.child_by_field_name("value")
        make = re.fullmatch(r"(.+)\.createStatement\(\s*\)", self.text(value), re.S)
        uses = [n for n in self.inside(self.body()) if n.type == "identifier" and self.text(n) == name and n.parent.id != decl.id]
        others = [n for n in uses if n.start_byte != call.func.obj.a]
        if not make or any(n.parent.type != "method_invocation" or self.text(n.parent.child_by_field_name("name")) != "close" for n in others):
            raise _Stop
        arg = call.args[0]
        expr, new, params, named = self.sql(arg, "?")
        if named:
            self.put(expr, new)
            new = self.src(arg)
        self.put(arg, "")
        p = self.place(call)
        whole = decl if decl.type == "resource" else decl.parent
        kind = whole.child_by_field_name("type")
        self.need_type("java.sql", "PreparedStatement")
        ready = f"{make.group(1)}.prepareStatement({new})"
        if decl.type != "resource" and whole.parent.id == p.node.parent.id:
            old = self.place(ir.Name(0, decl.start_byte, decl.end_byte, name))      # dời khai báo xuống ngay trước chỗ chạy, lúc câu SQL đã có
            end = self.data.find(b"\n", whole.end_byte) + 1
            if self.data[whole.end_byte:end].strip():
                raise _Stop
            self.put((old.start, end), "")
            self.before(p, [f"PreparedStatement {name} = {ready};", *self.sets(name, params)])
            return
        if p.node.start_byte <= whole.start_byte or named and expr.a > whole.start_byte:
            raise _Stop
        if self.text(kind) != "var":
            self.put((kind.start_byte, kind.end_byte), "PreparedStatement")
        self.put((value.start_byte, value.end_byte), ready)
        self.before(p, self.sets(name, params))

    def fix_cmdi(self) -> Fix:
        call = self.sink_call()
        args = call.args
        if args and isinstance(args[0], ir.Seq) and len(args) == 1:
            box, items = args[0], args[0].items
            code = self.src(box)
            head, tail = (code[:code.index("(") + 1], ")") if code.endswith(")") else ("{", "}")
        elif args and isinstance(call.func, ir.Name):               # new ProcessBuilder("sh", "-c", ...)
            box, items, head, tail = (args[0].a, args[-1].b), args, "", ""
        elif len(args) == 1:
            expr, _ = self.assigned(args[0])
            self.put(args[0], "new String[]{" + ", ".join(self.argv(expr)) + "}")
            return self.done(_CMD_NOTE)
        else:
            raise _Stop
        if len(items) != 3 or not all(isinstance(x, ir.Const) and isinstance(x.value, str) for x in items[:2]) \
                or not _SHELLS.match(items[0].value) or items[1].value.lower() not in ("-c", "/c"):
            raise _Stop
        self.put(box, head + ", ".join(self.argv(items[2])) + tail)
        return self.done(_CMD_NOTE)

    def folder(self, node) -> str:
        """Thư mục gốc dưới dạng một Path."""
        if self.dirty(node):
            raise _Stop
        code, kind = self.src(node), self.type_of(node)
        if isinstance(node, ir.Const) and isinstance(node.value, str) or kind == "String":
            return f"{self.paths}({code})"
        if kind == "Path" or re.match(r"(Paths\.get|Path\.of)\(", code):
            return code
        if kind == "File":
            return f"{code}.toPath()"
        raise _Stop

    def fix_path(self) -> Fix:
        call = self.sink_call()
        self.paths = "Paths.get" if "Paths." in self.file.text or "Path.of" not in self.file.text else "Path.of"
        inner = isinstance(call.func, ir.Attr) and call.func.name in ("delete", "mkdir", "mkdirs", "list", "listFiles", "createNewFile", "renameTo",
                                                                     "deleteOnExit") and self.src(call.func.obj) != "Files"
        node = call.func.obj if inner else call.args[0] if call.args else None
        outer = root = rest = None
        for _ in range(8):
            if isinstance(node, ir.Name):
                node, outer = self.assigned(node)[0], None
                continue
            if isinstance(node, ir.Concat):
                root, rest = self.cut(node)
                outer = outer or (node, ".toString()")
                break
            if not isinstance(node, ir.Call):
                raise _Stop
            f = f"{self.src(node.func.obj)}.{node.func.name}" if isinstance(node.func, ir.Attr) else getattr(node.func, "id", "")   # nút func của Java bao cả lời gọi
            args = node.args
            made = (node, "") if f in ("Paths.get", "Path.of") else (node, ".toFile()") if node.kind == "new" and f in ("File", "java.io.File") else None
            if made and len(args) == 1:
                node, outer = args[0], made
            elif made and args or isinstance(node.func, ir.Attr) and node.func.name == "resolve" and len(args) == 1:
                root = self.folder(args[0] if made else node.func.obj)
                rest, outer = [self.src(x) for x in (args[1:] if made else args)], made or (node, "")
                break
            elif isinstance(node.func, ir.Attr) and node.func.name in ("normalize", "toAbsolutePath", "toFile", "toPath", "toString") and not args:
                node, outer = node.func.obj, None
            else:
                raise _Stop
        if not rest:
            raise _Stop
        base, target = self.fresh("baseDir", "rootDir"), self.fresh("target", "safePath")
        self.need_type("java.nio.file", "Path")
        if self.paths in root:
            self.need_type("java.nio.file", self.paths.split(".")[0])
        if "org.springframework." in self.file.text:
            self.need_type("org.springframework.http", "HttpStatus")
            self.need_type("org.springframework.web.server", "ResponseStatusException")
            stop = "throw new ResponseStatusException(HttpStatus.NOT_FOUND);"
        else:
            stop = 'throw new SecurityException("Đường dẫn nằm ngoài thư mục cho phép");'
        self.before(self.place(outer[0]), [f"Path {base} = {root}.toAbsolutePath().normalize();",
                                           f"Path {target} = {base}{''.join(f'.resolve({x})' for x in rest)}.normalize();",
                                           f"if (!{target}.startsWith({base})) {{", self.unit + stop, "}"])
        self.put(outer[0], target + outer[1])
        return self.done(_PATH_NOTE)

    def cut(self, expr) -> tuple[str, list[str]]:
        """"/data/" + ten thành (Paths.get("/data"), [ten])."""
        head, tail = split_base(self, expr)
        return f"{self.paths}({head})", [tail]

    def fix_xss(self) -> Fix:
        if self.f.obs.what == "return":
            back = [n for n in ir.walk(self.fn.body) if isinstance(n, ir.Return) and n.line == self.f.line and n.value is not None]
            if len(back) != 1:
                raise _Stop
            value = back[0].value
        else:
            call = self.sink_call()
            if len(call.args) != 1:
                raise _Stop
            value = call.args[0]
        known = next((x for x in ("Encode.forHtml", "StringEscapeUtils.escapeHtml4") if x.split(".")[0] in self.imports), None)
        if not known:
            if "org.springframework." not in self.file.text:
                raise _Stop                     # Java không có sẵn hàm đổi ký tự HTML, không tự thêm thư viện
            self.need_type("org.springframework.web.util", "HtmlUtils")
            known = "HtmlUtils.htmlEscape"
        self.escape_in(value, lambda x: f"{known}({self.src(x) if self.is_text(self.src(x)) else f'String.valueOf({self.src(x)})'})")
        return self.done(_XSS_NOTE)

    def fix_secret(self) -> Fix:
        return typed_secret(self, "System.getenv({})", ("annotation", "marker_annotation", "annotation_argument_list", "switch_label"))


# ================= C# =================
_ADO = re.compile(r"(Sql|MySql|Npgsql|Sqlite|SQLite)(Command|Connection)$")


class CSharpMaker(Server):
    def using(self, space: str) -> bool:
        return space in self.file.module.stars

    def fix_sqli(self) -> Fix:
        if self.f.obs.what == "CommandText":
            self.command_text()
            return self.sql_done()
        call = self.sink_call()
        if len(call.args) < 1:
            raise _Stop
        name = call.func.name if isinstance(call.func, ir.Attr) else call.func.id
        if call.kind == "new":
            if not _ADO.match(name):
                raise _Stop
            expr, new, params, _ = self.sql(call.args[0], "@p{0}")
            self.put(expr, new)
            self.bind_after(call, params)
        elif len(call.args) != 1 or call.kwargs:
            raise _Stop
        elif re.search(r"SqlRaw(Async)?$|^SqlQueryRaw$", name):
            expr, new, params, _ = self.sql(call.args[0], "{{{i}}}", lambda t: t.replace("{", "{{").replace("}", "}}"))
            self.put(expr, new)
            self.put((call.args[0].b, call.args[0].b), ", " + ", ".join(params))
        elif re.match(r"Query|Execute", name) and self.type_of(call.func.obj).endswith("Connection"):      # Dapper
            expr, new, params, _ = self.sql(call.args[0], "@p{0}")
            self.put(expr, new)
            self.put((call.args[0].b, call.args[0].b), ", new { " + ", ".join(f"{self.tag}{i} = {p}" for i, p in enumerate(params, 1)) + " }")
        else:
            raise _Stop
        return self.sql_done()

    def adds(self, name: str, params: list[str]) -> list[str]:
        return [f'{name}.Parameters.AddWithValue("@{self.tag}{i}", {p});' for i, p in enumerate(params, 1)]

    def bind_after(self, call, params) -> None:
        p, holder = self.place(call), self.at(call).parent
        if holder.type == "equals_value_clause":
            holder = holder.parent
        if holder.type == "variable_declarator":
            name = self.text(holder.child_by_field_name("name") or holder.named_children[0])
        elif holder.type == "assignment_expression":
            name = self.text(holder.child_by_field_name("left"))
        else:
            raise _Stop
        if p.node.type == "using_statement":
            self.opening(p, p.node.child_by_field_name("body"), self.adds(name, params))
        elif p.node.type in ("local_declaration_statement", "expression_statement"):
            self.after(p, self.adds(name, params))
        else:
            raise _Stop

    def command_text(self) -> None:
        sets = [n for n in ir.walk(self.fn.body) if isinstance(n, ir.Assign) and n.line == self.f.line and isinstance(n.target, ir.Attr)
                and n.target.name == "CommandText"]
        if len(sets) != 1 or sets[0].aug:
            raise _Stop
        owner = sets[0].target.obj
        name, kind = self.src(owner), self.type_of(owner)
        if not _ADO.match(kind):
            m = re.search(rf"\b{re.escape(name)}\s*=\s*(\w+)\.CreateCommand\(", self.file.text)
            if not m or not _ADO.match(self.type_of(ir.Name(0, 0, 0, m.group(1)))):
                raise _Stop
        expr, new, params, _ = self.sql(sets[0].value, "@p{0}")
        self.put(expr, new)
        self.after(self.place(sets[0]), self.adds(name, params))

    def fix_cmdi(self) -> Fix:
        call = self.sink_call()
        if any(x.startswith("System.Web") for x in self.file.module.stars):     # .NET Framework chưa có danh sách đối số
            raise _Stop
        if len(call.args) == 2 and not call.kwargs:
            exe, line = call.args
        elif call.kind == "new" and {"FileName", "Arguments"} <= set(call.kwargs) and not call.args:
            exe, line = call.kwargs["FileName"], call.kwargs["Arguments"]
        else:
            raise _Stop
        if not isinstance(exe, ir.Const) or not isinstance(exe.value, str):
            raise _Stop
        if _SHELLS.match(exe.value):
            if "powershell" in exe.value.lower() or "pwsh" in exe.value.lower():
                raise _Stop
            words = self.argv(line, "/c" if "cmd" in exe.value.lower() else "-c")
            if "cmd" not in exe.value.lower():
                raise _Stop                     # sh -c "..." viết trong một chuỗi: dấu nháy lồng nhau, không tách chắc chắn được
            self.put(exe, words[0])
            words = words[1:]
        else:
            words = self.plain_words(self.assigned(line)[0])
        if not words:
            raise _Stop
        if call.kind == "new" and call.args:
            self.put((exe.b, line.b), "")
            self.put((call.b, call.b), " { ArgumentList = { " + ", ".join(words) + " } }")
        elif call.kind != "new":
            self.put(line, "new[] { " + ", ".join(words) + " }")
        else:
            node = self.at(line).parent
            if node.type != "assignment_expression":
                raise _Stop
            self.put((node.start_byte, node.end_byte), "ArgumentList = { " + ", ".join(words) + " }")
        return self.done(_CMD_NOTE)

    def plain_words(self, expr) -> list[str]:
        """Tách Arguments của chương trình gọi thẳng, không qua shell: ký hiệu shell chỉ là chữ, dấu \\ là chữ trừ khi đứng trước dấu nháy."""
        pieces = [x.value if isinstance(x, ir.Const) and isinstance(x.value, str) else x for x in self.flat(expr)]
        fixed = "".join(x for x in pieces if isinstance(x, str))
        if "'" in fixed or '\\"' in fixed or not isinstance(expr, ir.Concat) or not isinstance(pieces[0], str):
            raise _Stop
        out, word, quoted, any_ = [], [], False, False
        for x in pieces:
            if not isinstance(x, str):
                if not self.constant(x) and _PART_OF_CMD.search(self.src(x)):
                    raise _Stop
                word.append(x)
                any_ = True
                continue
            for ch in x:
                if ch == '"':
                    quoted, any_ = not quoted, True
                elif ch in " \t" and not quoted:
                    if any_:
                        out.append(self.template(word))
                    word, any_ = [], False
                else:
                    word.append(ch)
                    any_ = True
        if quoted:
            raise _Stop
        return out + ([self.template(word)] if any_ else [])

    def refuse(self, line_code: int = 404) -> str:
        head = self.data[self.fn.a:self.fn.b].decode("utf-8", "replace").split("{")[0]
        if self.fn.cls and re.search(r"\b(IActionResult|ActionResult)\b", head):
            return "return NotFound();"
        return f"throw new {'' if self.using('System') else 'System.'}UnauthorizedAccessException();"

    def fix_path(self) -> Fix:
        call = self.sink_call()
        if not call.args:
            raise _Stop
        expr, _ = self.assigned(call.args[0])
        lib = "Path" if self.using("System.IO") or re.search(r"(?<![\w.])Path\.\w", self.file.text) else "System.IO.Path"
        if isinstance(expr, ir.Concat):
            root, rest = split_base(self, expr)
        elif isinstance(expr, ir.Call) and self.src(expr.func).endswith("Path.Combine") and len(expr.args) > 1 and not self.dirty(expr.args[0]):
            root, rest = self.src(expr.args[0]), self.data[expr.args[1].a:expr.args[-1].b].decode("utf-8", "replace")
        else:
            raise _Stop
        base, target = self.fresh("baseDir", "rootDir"), self.fresh("target", "safePath")
        trim = "" if re.fullmatch(r'"(?:[^"\\]|\\.)*[^/\\"]"', root) else f".TrimEnd({lib}.DirectorySeparatorChar)"
        same = "StringComparison.Ordinal" if self.using("System") else "System.StringComparison.Ordinal"
        self.before(self.place(expr), [f"var {base} = {lib}.GetFullPath({root}){trim} + {lib}.DirectorySeparatorChar;",
                                       f"var {target} = {lib}.GetFullPath({lib}.Combine({base}, {rest}));",
                                       f"if (!{target}.StartsWith({base}, {same}))", "{", self.unit + self.refuse(), "}"])
        self.put(expr, target)
        return self.done(_PATH_NOTE)

    def fix_xss(self) -> Fix:
        call = self.sink_call()
        name = call.func.name if isinstance(call.func, ir.Attr) else call.func.id
        if name not in ("Content", "Text", "Write", "WriteAsync"):
            raise _Stop

        def wrap(x):
            code, kind = self.src(x), self.type_of(x)
            return f"WebUtility.HtmlEncode({code if kind in ('string', 'String') or 'Request.' in code else f'System.Convert.ToString({code})'})"
        self.escape_in(call.args[0], wrap)
        if not self.using("System.Net"):
            self.need("using System.Net;", "cs")
        return self.done(_XSS_NOTE)

    def fix_secret(self) -> Fix:
        call = "Environment.GetEnvironmentVariable({})" if self.using("System") else "System.Environment.GetEnvironmentVariable({})"
        return typed_secret(self, call, ("attribute_list", "parameter", "constant_pattern", "case_switch_label"))


def split_base(m: Server, expr) -> tuple[str, str]:
    """Tách biểu thức nối chuỗi thành (thư mục gốc, phần còn lại) tại dấu / cuối cùng trước dữ liệu người dùng."""
    parts = m.flat(expr)
    at = next((i for i, x in enumerate(parts) if m.dirty(x)), 0)
    last = parts[at - 1] if at else None
    if not isinstance(last, ir.Const) or not isinstance(last.value, str) or "/" not in last.value:
        raise _Stop
    cut = last.value.rindex("/")
    text = [x.value if isinstance(x, ir.Const) and isinstance(x.value, str) else x for x in parts]
    root = [*text[:at - 1], last.value[:cut]]
    if not any(root):
        root = ["/"]
    return m.template(root), m.template([last.value[cut + 1:], *text[at:]])


def typed_secret(m: Server, call: str, banned: tuple) -> Fix:
    s = m.f.secret
    if not s.span or not s.name:
        raise _Stop
    n = m.root.descendant_for_byte_range(*s.span)
    chain = []
    while n is not None:
        chain.append(n)
        n = n.parent
    if any(x.type in banned for x in chain):
        raise _Stop
    if re.search(rf"@\w+\([^)]*\b{re.escape(s.name)}\b|\[\w+\([^)\]]*\b{re.escape(s.name)}\b|\bcase\s+{re.escape(s.name)}\b", m.file.text):
        raise _Stop                             # chú thích và nhánh case chỉ nhận hằng lúc biên dịch
    field = next((x for x in chain if x.type in ("field_declaration", "local_declaration_statement")), None)
    word = next((x for x in field.children if m.text(x) == "const"), None) if field is not None else None
    if word is not None:
        if field.type != "field_declaration" or "private" not in m.text(field).split(s.name)[0]:
            raise _Stop
        m.put((word.start_byte, word.end_byte), "static readonly")
    env = re.sub(r"\W", "_", snake(s.name)).upper().strip("_")
    m.put(s.span, call.format(json.dumps(env)))
    return m.done(secret_note(env))


def secret_note(env: str) -> str:
    return (f"Khóa được đọc từ biến môi trường {env}. Trước khi chạy lại, hãy đặt biến này trên máy chủ. Khóa cũ coi như đã lộ: "
            "thu hồi và cấp khóa mới, vì nó vẫn còn trong lịch sử Git.")


# ================= PHP =================
_READS = {"file_get_contents", "readfile", "file", "include", "simplexml_load_file", "parse_ini_file", "unlink", "rmdir", "scandir", "opendir",
          "highlight_file", "show_source", "download"}
_CLEAN = re.compile(r"\\?(htmlspecialchars|htmlentities|e|intval|urlencode|rawurlencode|number_format|count|strlen|json_encode)\(")
_VARIABLE = re.compile(r"\$\w+(\[('[^']*'|\d+)\])?")


class PhpMaker(Server):
    plus = "."

    def lit(self, text: str, like: str = "") -> str:
        return "'" + text.replace("\\", "\\\\").replace("'", "\\'") + "'"

    def src(self, node) -> str:
        code = super().src(node)
        if isinstance(node, ir.Index) and isinstance(node.key, ir.Const) and isinstance(node.key.value, str) and re.fullmatch(r"\$\w+\[\w+\]", code):
            return f"{code[:code.index('[')]}[{self.lit(node.key.value)}]"          # "$_GET[q]" trong chuỗi: ra ngoài phải có dấu nháy
        return code

    def put(self, node_or_span, new: str) -> None:
        if isinstance(node_or_span, ir.Node):
            n = self.at(node_or_span)
            if n.type == "heredoc_body":
                node_or_span = (n.parent.start_byte, n.parent.end_byte)
        super().put(node_or_span, new)

    def laravel(self) -> bool:
        return self.f.route is not None and self.f.route.framework == "Laravel"

    # ---- SQL ----
    def driver(self, obj) -> str:
        """PDO hay mysqli, suy từ chỗ tạo kết nối."""
        name = obj.id.lstrip("$") if isinstance(obj, ir.Name) else obj.name if isinstance(obj, ir.Attr) else ""
        if not name:
            raise _Stop
        rx = re.compile(rf"(?:\$|->){re.escape(name)}\s*=\s*(?:new\s+\\?(PDO|mysqli)\b|\\?(mysqli)_connect)|\\?\b(PDO|mysqli)\s+\${re.escape(name)}\b")
        texts = [f.text for f in self.p.code if f.lang == "php"]
        for group in ([self.file.text], texts):
            kinds = {next(x for x in m if x) for t in group for m in rx.findall(t)}
            if len(kinds) == 1:
                return kinds.pop()
            if kinds:
                raise _Stop
        if name.lower() not in ("pdo", "mysqli"):           # có thể là lớp bọc riêng của dự án
            raise _Stop
        return "PDO" if name.lower() == "pdo" else "mysqli"

    def fix_sqli(self) -> Fix:
        call = self.sink_call()
        name = call.func.name if isinstance(call.func, ir.Attr) else call.func.id
        obj = call.func.obj if isinstance(call.func, ir.Attr) else None
        if obj is None:
            if len(call.args) != 2 or name not in ("mysqli_query", "pg_query"):
                raise _Stop
            if name == "pg_query":
                expr, new, params, _ = self.sql(call.args[1], "${0}")
                self.put(expr, new)
                self.put(call.func if call.func.b < call.args[0].a else (call.a, call.a + len(name)), "pg_query_params")
                self.put((call.args[1].b, call.args[1].b), f", [{', '.join(params)}]")
            else:
                self.mysqli(call, call.args[1], self.src(call.args[0]), True)
        elif self.src(obj).lstrip("\\") == "DB" or name in ("whereRaw", "orWhereRaw", "havingRaw", "selectRaw"):
            if len(call.args) != 1 or name in ("raw", "unprepared"):
                raise _Stop
            expr, new, params, _ = self.sql(call.args[0], "?")
            self.put(expr, new)
            self.put((call.args[0].b, call.args[0].b), f", [{', '.join(params)}]")
        elif name in ("get_results", "get_row", "get_var", "get_col") and self.src(obj).endswith("wpdb"):
            expr, new, params, _ = self.sql(call.args[0], "%s", lambda t: t.replace("%", "%%"))
            self.put(expr, f"{self.src(obj)}->prepare({', '.join([new, *params])})")
        elif len(call.args) != 1:
            raise _Stop
        elif self.driver(obj) == "mysqli":
            if name != "query":
                raise _Stop
            self.mysqli(call, call.args[0], self.src(obj), False)
        elif name == "prepare":
            self.pdo_prepare(call)
        elif name in ("query", "exec"):
            self.pdo(call, name, self.src(obj))
        else:
            raise _Stop
        return self.sql_done()

    def query(self, arg) -> tuple[str, list[str]]:
        """(mã của câu SQL, tham số). Câu SQL nằm trong biến thì sửa ngay chỗ gán và dùng lại biến đó."""
        expr, new, params, named = self.sql(arg, "?")
        if named:
            self.put(expr, new)
            new = self.src(arg)
        return new, params

    def alone(self, call) -> tuple[Place, str, bool]:
        """(câu lệnh, biến nhận kết quả nếu câu lệnh chỉ là $x = lời gọi, lời gọi đứng một mình)."""
        p, up = self.place(call), self.at(call).parent
        if up.type == "assignment_expression" and up.parent.id == p.node.id and up.child_by_field_name("left").type == "variable_name":
            return p, self.text(up.child_by_field_name("left")), False
        return p, "", up.id == p.node.id and p.node.type == "expression_statement"

    def pdo(self, call, name: str, conn: str) -> None:
        sql, params = self.query(call.args[0])
        p, holder, bare = self.alone(call)
        stmt = holder if holder and name == "query" else "$" + self.fresh("stmt", "stmt2", "cauLenh")
        lines = [f"{stmt} = {conn}->prepare({sql});", f"{stmt}->execute([{', '.join(params)}]);"]
        if bare or holder and name == "query":
            self.put((p.node.start_byte, p.node.end_byte), f"\n{p.pad}".join(lines))
        else:
            self.before(p, lines)
            self.put(call, stmt if name == "query" else f"{stmt}->rowCount()")

    def pdo_prepare(self, call) -> None:
        expr, new, params, _ = self.sql(call.args[0], "?")
        box = f"([{', '.join(params)}])"
        up = self.at(call).parent
        if up.type == "member_call_expression" and self.text(up.child_by_field_name("name")) == "execute":
            runs = [up]
        else:
            _, holder, _ = self.alone(call)
            runs = [n for n in self.inside(self.body()) if n.type == "member_call_expression" and self.text(n.child_by_field_name("name")) == "execute"
                    and self.text(n.child_by_field_name("object")) == holder]
            if not holder or re.search(rf"{re.escape(holder)}->bind", self.file.text):
                raise _Stop
        if len(runs) != 1 or self.text(runs[0].child_by_field_name("arguments")) != "()":
            raise _Stop
        args = runs[0].child_by_field_name("arguments")
        self.put(expr, new)
        self.put((args.start_byte, args.end_byte), box)

    def mysqli(self, call, arg, conn: str, plain: bool) -> None:
        """plain: viết theo kiểu hàm mysqli_*, ngược lại là kiểu đối tượng."""
        sql, params = self.query(arg)
        p, _, bare = self.alone(call)
        stmt = "$" + self.fresh("stmt", "stmt2", "cauLenh")
        lines, ready = [], []
        for i, code in enumerate(params, 1):
            if not _VARIABLE.fullmatch(code):               # bind_param nhận tham chiếu nên phải là biến
                name = "$" + self.fresh(f"param{i}", f"thamSo{i}")
                lines.append(f"{name} = {code};")
                code = name
            ready.append(code)
        kinds, values = "'" + "s" * len(ready) + "'", ", ".join(ready)
        run = f"mysqli_stmt_execute({stmt})" if plain else f"{stmt}->execute()"
        if plain:
            lines += [f"{stmt} = mysqli_prepare({conn}, {sql});", f"mysqli_stmt_bind_param({stmt}, {kinds}, {values});"]
        else:
            lines += [f"{stmt} = {conn}->prepare({sql});", f"{stmt}->bind_param({kinds}, {values});"]
        if bare:
            self.put((p.node.start_byte, p.node.end_byte), f"\n{p.pad}".join([*lines, run + ";"]))
        elif self.first_word in ("select", "show", "with", "describe", "explain"):
            self.before(p, [*lines, run + ";"])
            self.put(call, f"mysqli_stmt_get_result({stmt})" if plain else f"{stmt}->get_result()")
        else:                                               # INSERT, UPDATE, DELETE: mysqli_query cũng trả true/false
            self.before(p, lines)
            self.put(call, run)

    # ---- lệnh hệ thống ----
    def fixed(self, node) -> bool:
        """Hằng, hoặc biến chỉ được gán đúng một lần bằng một chuỗi viết sẵn."""
        sets = [n.value for n in ir.walk(self.fn.body) if isinstance(n, ir.Assign) and isinstance(node, ir.Name) and getattr(n.target, "id", "") == node.id]
        return self.constant(node) or len(sets) == 1 and isinstance(sets[0], ir.Const)

    def fix_cmdi(self) -> Fix:
        call = self.sink_call()
        if self.f.obs.what.removesuffix("()") not in ("shell_exec", "exec", "system", "passthru", "popen") or not call.args:
            raise _Stop
        expr, _ = self.assigned(call.args[0])
        if not isinstance(expr, ir.Concat):
            raise _Stop
        out, fixed = [], ""
        for x in self.flat(expr):
            if isinstance(x, ir.Const) and isinstance(x.value, str):
                fixed += x.value
                out.append(self.lit(x.value))
            elif not fixed.strip() or fixed.count('"') % 2 or fixed.count("'") % 2:
                raise _Stop                                 # tên chương trình do người dùng đưa, hoặc đã nằm trong dấu nháy
            else:
                code = self.src(x)
                if _PART_OF_CMD.search(code):
                    raise _Stop                             # cả một đoạn lệnh, bọc lại thì lệnh chạy sai
                out.append(self.atom(x) if self.fixed(x) or code.startswith("escapeshellarg(") else f"escapeshellarg({code})")
        new = " . ".join(out)
        self.put(expr, f"shell_exec({new})" if self.src(expr).startswith("`") else new)
        return self.done("Mỗi giá trị chèn vào lệnh được bọc bằng escapeshellarg, nên shell chỉ coi nó là một đối số. "
                         "Giá trị bắt đầu bằng dấu gạch ngang vẫn có thể bị hiểu là tùy chọn của chương trình đó.")

    # ---- đường dẫn ----
    def fix_path(self) -> Fix:
        call = self.sink_call()
        name = self.f.obs.what.removesuffix("()")
        mode = call.args[1] if name == "fopen" and len(call.args) > 1 else None
        if not call.args or name not in _READS and not (isinstance(mode, ir.Const) and mode.value in ("r", "rb")):
            raise _Stop                                     # realpath chỉ dùng được cho file đã có
        expr, _ = self.assigned(call.args[0])
        if not isinstance(expr, ir.Concat):
            raise _Stop
        root, _ = split_base(self, expr)
        base, target = "$" + self.fresh("baseDir", "rootDir"), "$" + self.fresh("target", "safePath")
        stop = ["abort(404);"] if self.laravel() else ["http_response_code(404);", "exit;"]
        self.before(self.place(expr), [
            f"{base} = realpath({root});", f"{target} = realpath({self.src(expr)});",
            f"if ({base} === false || {target} === false || strpos({target}, {base} . DIRECTORY_SEPARATOR) !== 0) {{",
            *(self.unit + x for x in stop), "}"])
        self.put(expr, target)
        return self.done(_PATH_NOTE)

    # ---- XSS, giải tuần tự ----
    def fix_xss(self) -> Fix:
        self.wrapped = 0
        self.escape_html(self.assigned(self.sink_call().args[0])[0])
        if not 0 < self.wrapped <= 8:
            raise _Stop
        return self.done(_XSS_NOTE)

    def escape_one(self, x) -> str:
        code = self.src(x)
        if self.constant(x) or not self.dirty(x) or _CLEAN.match(code):
            return ""
        self.plain(x)
        self.wrapped += 1
        return f"e({code})" if self.laravel() else f"htmlspecialchars({code}, ENT_QUOTES, 'UTF-8')"

    def escape_html(self, node) -> None:
        if isinstance(node, ir.Concat) and node.style == "f":           # "<p>$x</p>": viết lại thành phép nối
            out = []
            for x in node.parts:
                out.append(self.lit(x.value) if isinstance(x, ir.Const) and isinstance(x.value, str) else self.escape_one(x) or self.atom(x))
            if self.wrapped:
                self.put(node, " . ".join(out))
        elif isinstance(node, ir.Concat):
            for x in node.parts:
                self.escape_html(x)
        elif new := self.escape_one(node):
            self.put(node, new)

    def fix_deser(self) -> Fix:
        call = self.sink_call()
        if self.f.obs.what != "unserialize()" or len(call.args) != 1:
            raise _Stop
        self.put((call.args[0].b, call.args[0].b), ", ['allowed_classes' => false]")
        return self.done("unserialize chỉ còn dựng số, chuỗi và mảng, không tạo đối tượng. Nếu dữ liệu vốn chứa đối tượng thì nên chuyển sang JSON.")

    # ---- khóa lộ ----
    def fix_secret(self) -> Fix:
        s = self.f.secret
        if not s.span or not s.name:
            raise _Stop
        n = self.root.descendant_for_byte_range(*s.span)
        while n is not None:
            if n.type in ("const_declaration", "property_declaration", "simple_parameter", "property_promotion_parameter", "encapsed_string"):
                raise _Stop                                 # các chỗ này chỉ nhận hằng, không gọi hàm được
            n = n.parent
        env = re.sub(r"\W", "_", snake(s.name)).upper().strip("_")
        lead = self.data[:s.span[0]].decode("utf-8", "replace").rstrip()
        if lead.endswith(("?:", "??", "||")) or re.search(r"\benv\([^)]*,$", lead):
            self.put(s.span, "''")
        else:
            inside = self.f.rel.startswith("config/") and "Illuminate" in "".join(f.text for f in self.p.code if f.lang == "php")
            self.put(s.span, f"{'env' if inside else 'getenv'}('{env}')")
        self.need(f"{env}=", "top", ".env.example")
        return self.done(secret_note(env))

    # ---- quyền sở hữu ----
    def fix_idor(self) -> Fix:
        """Eloquent và DB::table: thêm điều kiện chủ sở hữu ngay đầu truy vấn."""
        q = self.f.obs.query
        for call in self.calls():
            m = re.match(r"(\\?[\w\\]+)::(?=(?:find|findOrFail|where)\()", self.src(call))
            table = re.match(r"\\?DB::table\([^()]*\)(?=->)", self.src(call))
            if m and m.group(1).lstrip("\\") != "DB" or table:
                own = f"where('{q.owner_col}', auth()->id())"
                at = call.a + len((m or table).group().encode())
                self.put((at, at), f"->{own}" if table else f"{own}->")
                return self.done(f"Truy vấn có thêm điều kiện {q.owner_col} bằng mã người đang đăng nhập, nên bản ghi của người khác coi như không tồn tại.")
        raise _Stop


MAKERS = {"java": JavaMaker, "csharp": CSharpMaker, "php": PhpMaker}
