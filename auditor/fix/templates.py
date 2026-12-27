"""Khuôn vá: viết lại đúng đoạn có lỗi theo cách an toàn, không cần AI. Không chắc chắn thì trả None."""
import json
import logging
import posixpath
import re
import shlex
from dataclasses import dataclass, field

from ..index import ir
from ..index.project import JS_LANGS
from ..index.tables import snake

MARKS = {"sqlite3": "?", "aiosqlite": "?", "better-sqlite3": "?", "mysql": "?", "mysql2": "?", "mysql2/promise": "?", "mariadb": "?",
         "psycopg2": "%s", "psycopg": "%s", "pymysql": "%s", "MySQLdb": "%s", "mysql.connector": "%s", "django.db": "%s",
         "asyncpg": "$", "pg": "$"}
_VALUE_BEFORE = re.compile(r"(=|<|>|\blike|\blimit(\s+[^\s,()]+\s*,)?|\boffset|\bbetween(\s+\S+\s+and)?)\s*$", re.I)
_NOT_CALL = re.compile(r"(\b(and|or|not|where|on|select|from|having|by|as|exists|when|then|else|using|union|all|any|some|join|key|index|into|table)"
                       r"|\b(into|on|table|join|references)\s+\S+)$", re.I)
_ESCAPED = re.compile(r"escape|addslashes|\bquote\w*\(", re.I)
_PART_OF_CMD = re.compile(r"(args|arguments|options|opts|flags|params|cmd|command|devnull|redirect)\W*$", re.I)
_SLOT = "\ue000"        # ký tự dành riêng, json.dumps giữ nguyên nên không lẫn với chữ trong mã
_ORDERING = re.compile(r"\b(order|group)\s+by\b[^()]*$", re.I)
_SHELL_META = re.compile(r"[|&;<>$`*?(){}~!\n\\\[\]#]")
_TAG = re.compile(r"</?[a-z][\w-]*[\s>/]|<!--", re.I)
_MARKUP = re.compile(r"html|markup|render|template|partial|fragment", re.I)
_OWNER_EXPR = {
    "python": [r"session\[['\"](?:user_id|uid)['\"]\]", r"session\.get\(['\"](?:user_id|uid)['\"]\)", r"current_user\.id\b",
               r"g\.user\.id\b", r"g\.user\[['\"]id['\"]\]", r"g\.user_id\b"],
    "javascript": [r"req\.user\.id\b", r"req\.session\.userId\b", r"req\.session\.user\.id\b", r"req\.userId\b", r"req\.auth\.userId\b"],
}
ESCAPE_JS = """function escapeHtml(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}"""


@dataclass
class Fix:
    spans: dict[str, list[tuple[int, int, str]]]
    note: str
    ensure: list[dict] = field(default_factory=list)
    test: str | None = None
    framework: str | None = None


class _Stop(Exception):
    """Đoạn mã này không khớp khuôn nào chắc chắn đúng."""


def make(project, engine, finding) -> Fix | None:
    f = project.files[finding.rel]
    from .server_templates import MAKERS        # file đó kế thừa Maker nên chỉ nạp được lúc này
    kind = MAKERS.get(f.lang, Maker)
    maker = getattr(kind, "fix_" + finding.rule, None)
    if maker is None or not f.module or f.lang not in ("python", *JS_LANGS, *MAKERS):
        return None
    try:
        return maker(kind(project, engine, finding))
    except _Stop:
        return None
    except (AttributeError, IndexError, KeyError, TypeError):       # dạng mã lạ: thiếu một bản vá còn hơn hỏng cả lượt quét
        logging.getLogger(__name__).exception("Khuôn %s lỗi tại %s:%s", finding.rule, finding.rel, finding.line)
        return None


def _imports(module) -> dict[str, tuple]:
    """Tên đã nhập ở đầu file, gồm cả const x = require("y") và const { a } = require("y")."""
    out = dict(module.imports)
    for n in module.funcs[ir.MODULE].body:
        if isinstance(n, ir.Assign) and isinstance(n.target, ir.Name):
            src, member = (n.value.obj, n.value.name) if isinstance(n.value, ir.Attr) else (n.value, None)
            if isinstance(src, ir.Name) and src.id.startswith("require:"):
                out[n.target.id] = (src.id.removeprefix("require:").removeprefix("node:"), member)
    return out


def _value_spot(before: str) -> bool:
    """Chỗ ngay sau đoạn SQL này có chắc là một giá trị không. Tên cột, điều kiện viết sẵn mà thành tham số thì truy vấn chạy sai trong im lặng."""
    if _VALUE_BEFORE.search(before):
        return True
    if not re.search(r"[,(]\s*$", before):
        return False
    depth, text = 0, re.sub(r"'(?:[^']|'')*'", lambda m: "x" * len(m.group()), before)
    for at in range(len(text) - 1, -1, -1):             # dấu ( chưa đóng gần nhất
        depth += (text[at] == ")") - (text[at] == "(")
        if depth < 0:
            head = text[:at].rstrip()
            return bool(re.search(r"\bin$|\bvalues\s*(\([^()]*\)\s*,\s*)*$", head, re.I) or re.search(r"\w$", head) and not _NOT_CALL.search(head))
    return False


class Maker:
    def __init__(self, project, engine, finding):
        self.p, self.e, self.f = project, engine, finding
        self.file = project.files[finding.rel]
        self.js = self.file.lang in JS_LANGS
        self.data = self.file.text.encode("utf-8", "surrogatepass")
        self.fn = self.file.module.funcs.get(finding.qual)
        self.imports = _imports(self.file.module)
        self.spans: list[tuple[int, int, str]] = []
        self.ensure: list[dict] = []

    # ---- đọc mã ----
    def src(self, node) -> str:
        return self.data[node.a:node.b].decode("utf-8", "replace")

    def calls(self) -> list[ir.Call]:
        return [n for n in ir.walk(self.fn.body) if isinstance(n, ir.Call) and n.line == self.f.line] if self.fn else []

    def sink_call(self) -> ir.Call:
        """Lời gọi nhạy cảm: đúng dòng, đúng tên hàm ghi trong phát hiện."""
        name = self.f.obs.what.removesuffix("()")
        found = [c for c in self.calls() if (c.func.name if isinstance(c.func, ir.Attr) else getattr(c.func, "id", "")) == name]
        if len(found) != 1:
            raise _Stop
        return found[0]

    def assigned(self, node):
        """Biểu thức đã gán cho biến, chỉ khi biến đó được gán đúng một lần trong hàm."""
        if not isinstance(node, ir.Name):
            return node, None
        sets = [n for n in ir.walk(self.fn.body) if isinstance(n, ir.Assign) and isinstance(n.target, ir.Name) and n.target.id == node.id]
        if len(sets) != 1 or sets[0].aug or sets[0].line > node.line:
            raise _Stop
        return sets[0].value, sets[0]

    def flat(self, node) -> list:
        if isinstance(node, ir.Concat):
            return [x for p in node.parts for x in self.flat(p)]
        return [node]

    def constant(self, node) -> bool:
        if isinstance(node, ir.Const):
            return True
        if isinstance(node, ir.Name):
            v = self.e.global_(self.f.rel, node.id)
            local = {p.name for p in self.fn.params} | {n.target.id for n in ir.walk(self.fn.body) if isinstance(n, ir.Assign)
                                                        and isinstance(n.target, ir.Name)}
            return v is not None and v.is_const and (node.id not in local or self.f.qual == ir.MODULE)
        return False

    def names(self) -> set[str]:
        """Tên đang dùng trong hàm, để biến mới không đè lên."""
        return set(re.findall(r"\w+", "\n".join(self.file.lines[self.fn.line - 1:self.fn.end_line]))) | set(self.imports)

    def fresh(self, *options: str) -> str:
        used = self.names()
        for x in options:
            if x not in used:
                return x
        raise _Stop

    def lit(self, text: str, like: str = "") -> str:
        """Chuỗi cố định viết theo kiểu dấu nháy của đoạn cũ."""
        if "\n" in text:
            if self.js:
                return "`" + text.replace("\\", "\\\\").replace("`", "\\`").replace("${", "\\${") + "`"
            return '"""' + text.replace("\\", "\\\\").replace('"""', '\\"""') + '"""'
        out = json.dumps(text, ensure_ascii=False)
        single = re.match(r"[a-zA-Z]*'", like) or like.startswith("`") and "'" not in text
        return "'" + out[1:-1].replace('\\"', '"') + "'" if single and "'" not in text else out

    def template(self, pieces: list, like: str = "") -> str:
        """Ghép chữ và biểu thức thành f-string hoặc template literal; chỉ có chữ thì là chuỗi thường."""
        pieces = [p for p in pieces if p != ""]
        if all(isinstance(p, str) for p in pieces):
            return self.lit("".join(pieces), like)
        if len(pieces) == 1:
            return self.src(pieces[0])
        if self.js:
            return "`" + "".join(p.replace("\\", "\\\\").replace("`", "\\`").replace("${", "\\${") if isinstance(p, str)
                                 else "${" + self.src(p) + "}" for p in pieces) + "`"
        text = "".join(p if isinstance(p, str) else _SLOT for p in pieces)
        body = self.lit(text.replace("{", "{{").replace("}", "}}"), like)
        quote = body[0]
        for p in pieces:
            if not isinstance(p, str):
                code = self.src(p)
                if "\n" in code or "\\" in code:
                    raise _Stop
                if quote in code:
                    other = "'" if quote == '"' else '"'
                    if other in code or len(body) > 2 and body.startswith(quote * 3):
                        raise _Stop
                    code = code.replace(quote, other)
                body = body.replace(_SLOT, "{" + code + "}", 1)
        return "f" + body

    def need(self, line: str, mode: str = "", file: str = "") -> None:
        self.ensure.append({"file": file or self.f.rel, "kind": "ensure", "line": line, "mode": mode or ("js" if self.js else "py")})

    def need_import(self, name: str, line: str) -> None:
        if name not in self.imports:
            self.need(line)

    def put(self, node_or_span, new: str) -> None:
        a, b = node_or_span if isinstance(node_or_span, tuple) else (node_or_span.a, node_or_span.b)
        self.spans.append((a, b, new))

    def done(self, note: str, test: str | None = None) -> Fix:
        framework = None if test is None else "node:test" if self.js else "pytest"
        return Fix({self.f.rel: self.spans} if self.spans else {}, note, self.ensure, test, framework)

    def statement(self, node) -> tuple[int, str]:
        """Chỗ chèn câu lệnh ngay trước câu lệnh chứa node: (vị trí byte đầu dòng, phần thụt lề)."""
        best = None
        todo = list(self.fn.body)
        while todo:
            st = todo.pop()
            if not isinstance(st, ir.Node) or not st.a <= node.a < st.b:
                continue
            start = self.data.rfind(b"\n", 0, st.a) + 1
            lead = self.data[start:st.a].decode("utf-8", "replace")
            if not re.sub(r"\b(const|let|var)\b", "", lead).strip() and not self.data[st.a:st.b].startswith(b"elif"):
                best = (start, re.match(r"\s*", lead).group())
            for name in ("body", "orelse", "final"):
                todo += getattr(st, name, None) or []
            for h in getattr(st, "handlers", None) or []:
                todo += h if isinstance(h, (list, tuple)) else [h]
        if best is None:
            raise _Stop
        inside = [n for n in ir.walk(self.fn.body) if isinstance(n, (ir.Loop, ir.Comp)) and n.a <= node.a < n.b
                  and (isinstance(n, ir.Comp) or n.test is not None and n.test.a <= node.a < n.test.b)]
        maybe = [n for n in ir.walk(self.fn.body) if n.a <= node.a < n.b and (
            isinstance(n, ir.Cond) and not n.test.a <= node.a < n.test.b or isinstance(n, ir.Bool) and node.a >= n.items[0].b)]
        if inside or maybe:             # đoạn chỉ chạy khi điều kiện đúng: dời lên trước thì nó sẽ luôn chạy
            raise _Stop
        return best

    # ---- SQL ----
    def joined(self, node) -> bool:
        """Giá trị là nhiều phần tử nối lại: "','".join(ids)."""
        value = node
        if isinstance(node, ir.Name):
            sets = [n.value for n in ir.walk(self.fn.body) if isinstance(n, ir.Assign) and getattr(n.target, "id", "") == node.id]
            value = sets
        return any(isinstance(n, ir.Call) and (n.func.name if isinstance(n.func, ir.Attr) else getattr(n.func, "id", "")).lower() in ("join", "implode")
                   for n in ir.walk(value))

    def marks(self) -> str:
        def of(module):
            for mod, name in module.imports.values():
                for key in (mod, f"{mod}.{name}", mod.split(".")[0]):
                    if key in MARKS:
                        return MARKS[key]
        near = of(self.file.module)
        if near:
            return near
        for f in self.p.code:
            if (f.lang in JS_LANGS) == self.js and (got := of(f.module)):
                return got
        raise _Stop

    def bind(self, pieces: list, mark: str, existing: list, first: int = 1):
        """Đổi mọi chỗ chèn biến ở vị trí giá trị thành chỗ giữ chỗ. Trả (các mảnh của câu SQL, danh sách tham số)."""
        out, params, old = [""], [], list(existing)
        quote, held = "", []
        last = None                     # vị trí ngay sau chỗ giữ chỗ vừa thêm

        def apart(ch=""):
            """Hai giá trị dính liền nhau ("id=" + a + b) là một giá trị duy nhất, không tách thành tham số được."""
            if last == (len(out), len(out[-1])) and (not ch or ch.isalnum() or ch == "_"):
                raise _Stop

        def add_mark(expr):
            nonlocal last
            if _ESCAPED.search(expr):               # đã tự thêm dấu \\ hoặc dấu nháy: ràng buộc nữa thì dữ liệu bị đổi
                raise _Stop
            apart()
            params.append(expr)
            out[-1] += f"${first + len(params) - 1}" if mark == "$" else mark
            last = len(out), len(out[-1])

        for k, p in enumerate(pieces):
            if not isinstance(p, str):
                if not self.constant(p) and self.joined(p):
                    raise _Stop
                if quote:
                    held.append(p)
                elif self.constant(p):
                    apart()
                    out.extend([p, ""])
                else:
                    before = "".join(x if isinstance(x, str) else "x" for x in out)
                    after = pieces[k + 1] if k + 1 < len(pieces) else ""
                    if re.search(r"\bin\s*\(\s*$", before, re.I) and isinstance(after, str) and after.lstrip().startswith(")"):
                        raise _Stop            # IN (danh sách nối sẵn): một chỗ giữ chỗ chỉ nhận được một giá trị
                    if not _value_spot(before) or _ORDERING.search(before):
                        raise _Stop            # tên bảng, tên cột: cần danh sách cho phép, không ràng buộc được
                    add_mark(self.src(p))
                continue
            i = 0
            while i < len(p):
                ch = p[i]
                if quote:
                    if ch == quote and p[i + 1:i + 2] == quote:
                        held.append(ch * 2)
                        i += 1
                    elif ch == quote:
                        body, quote, was = held, "", quote
                        held = []
                        if any(not isinstance(x, str) for x in body):
                            add_mark(self.template(self._glue([x.replace(was * 2, was) if isinstance(x, str) else x for x in body])))
                        else:
                            text = "".join(body)
                            out[-1] += was + (text.replace("%", "%%") if mark == "%s" and not existing else text) + was
                    else:
                        held.append(ch)
                elif ch in "'\"":
                    quote = ch
                elif existing and (p.startswith("%s", i) if mark == "%s" else ch == mark):
                    if mark == "$" or not old:
                        raise _Stop
                    add_mark(old.pop(0))
                    i += len(mark) - 1
                else:
                    apart(ch)
                    out[-1] += ch
                i += 1
        if quote or old:
            raise _Stop
        return out, params

    @staticmethod
    def _glue(pieces: list) -> list:
        out = []
        for p in pieces:
            if isinstance(p, str) and out and isinstance(out[-1], str):
                out[-1] += p
            else:
                out.append(p)
        return out

    def params_of(self, call) -> tuple[ir.Node | None, list[str]]:
        """Bộ tham số đang có của lời gọi: nút và mã nguồn từng phần tử."""
        if len(call.args) < 2:
            return None, []
        box = call.args[1]
        if isinstance(box, ir.Seq) and box.kind != "set":
            return box, [self.src(x) for x in box.items]
        if self.js and isinstance(box, ir.Lambda):
            return None, []
        raise _Stop

    def box(self, params: list[str]) -> str:
        if self.js:
            return "[" + ", ".join(params) + "]"
        return "(" + ", ".join(params) + ("," if len(params) == 1 else "") + ")"

    def fix_sqli(self) -> Fix:
        call = self.sink_call()
        if call.func.name in ("executescript", "exec", "raw") or isinstance(call.func.obj, ir.Call) and "prepare" in self.src(call.func.obj):
            raise _Stop
        if not call.args:
            raise _Stop
        arg = call.args[0]
        wrapped = isinstance(arg, ir.Call) and self.src(arg.func).endswith("text") and arg.args
        expr, _ = self.assigned(arg.args[0] if wrapped else arg)
        if not isinstance(expr, ir.Concat):
            raise _Stop
        pieces = [x.value if isinstance(x, ir.Const) and isinstance(x.value, str) else x for x in self.flat(expr)]
        if wrapped:                             # SQLAlchemy: tham số có tên
            sql, params = self.bind(pieces, "$", [])
            if len(call.args) > 1:
                raise _Stop
            sql = [re.sub(r"\$(\d+)", r":p\1", x) if isinstance(x, str) else x for x in sql]
            box = "{" + ", ".join(f'"p{i}": {x}' for i, x in enumerate(params, 1)) + "}"
            self.put((arg.b, arg.b), ", " + box)
        elif self.js and re.search(r"(^|\.)sequelize$", self.src(call.func.obj), re.I):    # Sequelize: tham số nằm trong tùy chọn bind
            options = call.args[1] if len(call.args) > 1 else None
            if any("$" in x for x in pieces if isinstance(x, str)) or len(call.args) > 2 or options and (
                    not isinstance(options, ir.Map) or any(not isinstance(k, str) or k in ("bind", "replacements") for k, _ in options.items)):
                raise _Stop
            sql, params = self.bind(pieces, "$", [])
            box = f"bind: {self.box(params)}"
            if options:
                self.put((options.a + 1, options.a + 1), f" {box}{',' if options.items else ' '}")
            else:
                self.put((arg.b, arg.b), f", {{ {box} }}")
        else:
            mark = self.marks()
            old, existing = self.params_of(call)
            sql, params = self.bind(pieces, mark, existing)
            if mark == "$" and not self.js:     # asyncpg nhận từng tham số rời
                self.put((arg.b, arg.b), ", " + ", ".join(params))
            elif old:
                self.put(old, self.box(params))
            else:
                self.put((arg.b, arg.b), ", " + self.box(params))
        if not params:
            raise _Stop
        self.put(expr, self.template(sql, self.src(expr)))
        return self.done("Câu SQL giờ là chuỗi cố định, dữ liệu đi riêng qua tham số ràng buộc nên không thể trở thành lệnh.",
                         self.route_test("dau_nhay", "O'Brien", "giá trị có dấu nháy được xử lý như dữ liệu thường"))

    # ---- lệnh hệ thống ----
    def fix_cmdi(self) -> Fix:
        call = self.sink_call()
        name = call.func.name if isinstance(call.func, ir.Attr) else call.func.id
        expr, assign = self.assigned(call.args[0])
        words = self.words(expr)
        listed = "[" + ", ".join(words) + "]"
        if self.js:
            safe = {"exec": "execFile", "execSync": "execFileSync"}.get(name)
            if not safe or assign or len(call.args) > 1 and not isinstance(call.args[-1], (ir.Lambda, ir.Name, ir.Map)):
                raise _Stop
            if isinstance(call.func, ir.Attr):
                self.put((call.func.b - len(name), call.func.b), safe)
            else:
                self.put(call.func, safe)
                if safe not in self.imports:
                    esm = re.search(r"^import\s", self.file.text, re.M)
                    self.need(f'import {{ {safe} }} from "node:child_process";' if esm
                              else f'const {{ {safe} }} = require("node:child_process");')
            self.put(expr, f"{words[0]}, [{', '.join(words[1:])}]")
        elif name in ("system", "popen"):
            if assign:
                self.put(expr, listed)
                listed = self.src(call.args[0])
            self.need_import("subprocess", "import subprocess")
            tail = ".returncode" if name == "system" else ".stdout"
            extra = "" if name == "system" else ", capture_output=True, text=True"
            if name == "popen":
                raise _Stop                     # popen trả đối tượng file, đổi sang subprocess sẽ làm hỏng mã phía sau
            self.put(call, f"subprocess.run({listed}{extra}){tail}")
        else:
            shell = call.kwargs.get("shell")
            if not isinstance(shell, ir.Const) or shell.value is not True:
                raise _Stop
            m = re.search(rb",\s*shell\s*=\s*$", self.data[call.a:shell.a])
            if not m:
                raise _Stop
            self.put(expr, listed)
            self.put((call.a + m.start(), shell.b), "")
        return self.done("Chương trình được gọi bằng danh sách đối số, không qua shell, nên ký tự đặc biệt không tạo ra lệnh mới. "
                         "Giá trị bắt đầu bằng dấu gạch ngang vẫn có thể bị hiểu là tùy chọn của chương trình đó.",
                         self.route_test("ky_tu_dac_biet", "a b;c", "ký tự đặc biệt chỉ là một phần của đối số"))

    def words(self, expr) -> list[str]:
        """Tách câu lệnh thành từng đối số. Có ký hiệu của shell thì không tách được."""
        nodes, text = [], ""
        for x in self.flat(expr):
            if isinstance(x, ir.Const) and isinstance(x.value, str):
                if _SHELL_META.search(x.value) or "%" in x.value and self.js is False and "%" in x.value.split("%")[-1:]:
                    raise _Stop
                text += x.value
            elif not self.constant(x) and _PART_OF_CMD.search(self.src(x)):
                raise _Stop                     # biến chứa cả một đoạn lệnh, không phải một đối số
            else:
                nodes.append(x)
                text += "\0"
        if not isinstance(expr, ir.Concat) or text.startswith("\0"):
            raise _Stop
        try:
            parts = shlex.split(text)
        except ValueError:
            raise _Stop from None
        out = []
        for word in parts:
            pieces = []
            for i, chunk in enumerate(word.split("\0")):
                if i:
                    pieces.append(nodes.pop(0))
                pieces.append(chunk)
            out.append(self.template([x for x in pieces if x != ""] or [""]))
        return out

    # ---- đường dẫn ----
    def fix_path(self) -> Fix:
        call = self.sink_call()
        arg = call.args[0] if call.args else call.func.obj if isinstance(call.func, ir.Attr) else None
        if arg is None or isinstance(call.func, ir.Attr) and call.func.name in ("read_text", "read_bytes", "write_text", "write_bytes", "open", "unlink") \
                and not isinstance(call.func.obj, ir.Name):
            raise _Stop
        if isinstance(call.func, ir.Attr) and call.func.name in ("read_text", "read_bytes", "write_text", "write_bytes", "unlink"):
            arg = call.func.obj
        expr, assign = self.assigned(arg)
        return self.path_js(call, expr, assign) if self.js else self.path_py(call, expr, assign)

    def split_path(self, expr) -> tuple[str, str]:
        """(thư mục gốc, đường dẫn đầy đủ) dưới dạng mã nguồn. Gốc phải là phần không do người dùng đưa."""
        if isinstance(expr, ir.Call) and len(expr.args) >= 2 and self.src(expr.func).split(".")[-1] in ("join", "resolve"):
            head = expr.args[0]
            if isinstance(head, ir.Star) or self.dirty(head):
                raise _Stop
            return self.src(head), self.src(expr)
        if isinstance(expr, ir.Concat):
            head = expr.parts[0]
            if isinstance(head, ir.Const) and isinstance(head.value, str) and "/" in head.value and len(self.flat(expr)) > 1:
                return self.lit(head.value[:head.value.rindex("/")] or "/", '"'), self.src(expr)
        raise _Stop

    def dirty(self, node) -> bool:
        """Biểu thức có chứa dữ liệu của người dùng không: tên biến nằm trên đường đi của dữ liệu."""
        labels = {re.split(r"[.\[ ]", x)[0] for x in self.f.proof.get("sources", ())}
        used = {n.id for n in ir.walk(node) if isinstance(n, ir.Name)}
        lines = {s[2] for s in self.f.steps if s[1] == self.f.rel}
        tainted = {n.target.id for n in ir.walk(self.fn.body) if isinstance(n, ir.Assign) and isinstance(n.target, ir.Name) and n.line in lines}
        return bool(used & (labels | tainted | {p.name for p in self.fn.params}))

    def refuse(self, line_code: int = 404) -> str:
        """Cách từ chối yêu cầu theo đúng khung web của file."""
        if self.js:
            res = next((p.name for p in self.fn.params if p.name in ("res", "response", "reply")), None)
            return f"return {res}.status({line_code}).end();" if res else 'throw new Error("Đường dẫn nằm ngoài thư mục cho phép");'
        kind = self.f.route.framework if self.f.route else ""
        if kind == "Flask" or any(m == "flask" for m, _ in self.imports.values()):
            self.need_import("abort", "from flask import abort")
            return f"abort({line_code})"
        if kind == "FastAPI":
            self.need_import("HTTPException", "from fastapi import HTTPException")
            return f"raise HTTPException(status_code={line_code})"
        if kind == "Django":
            self.need_import("Http404", "from django.http import Http404")
            return "raise Http404"
        return 'raise ValueError("Đường dẫn nằm ngoài thư mục cho phép")'

    def path_py(self, call, expr, assign) -> Fix:
        pad_unit = "    "
        if isinstance(expr, ir.Bin) and expr.op == "/":         # pathlib: BASE / name
            left = expr
            while isinstance(left, ir.Bin) and left.op == "/":
                left = left.left
            if self.dirty(left):
                raise _Stop
            base, target = self.fresh("base_dir", "root_dir"), assign.target.id if assign else self.fresh("target", "safe_path")
            check = f"if not {target}.is_relative_to({base}):"
            new_base, new_target = f"{base} = ({self.src(left)}).resolve()", f"({base}{self.src(expr)[left.b - expr.a:]}).resolve()"
        else:
            root, full = self.split_path(expr)
            base, target = self.fresh("base_dir", "root_dir"), assign.target.id if assign else self.fresh("target", "safe_path")
            self.need_import("os", "import os")
            check = f"if not {target}.startswith({base} + os.sep):"
            new_base = f"{base} = os.path.realpath({root})"
            new_target = f"os.path.realpath({full.replace(root, base, 1) if isinstance(expr, ir.Call) else full})"
        stop = self.refuse()
        if assign:
            at, pad = self.statement(assign)
            self.put((at, at), f"{pad}{new_base}\n")
            self.put(expr, new_target)
            end = self.data.find(b"\n", assign.b)
            end = len(self.data) if end < 0 else end
            if self.data[assign.b:end].strip():
                raise _Stop
            self.put((end, end), f"\n{pad}{check}\n{pad}{pad_unit}{stop}")
        else:
            at, pad = self.statement(call)
            self.put((at, at), f"{pad}{new_base}\n{pad}{target} = {new_target}\n{pad}{check}\n{pad}{pad_unit}{stop}\n")
            self.put(expr, target)
        return self.path_done()

    def path_js(self, call, expr, assign) -> Fix:
        root, full = self.split_path(expr)
        base, target = self.fresh("baseDir", "rootDir"), assign.target.id if assign else self.fresh("target", "safePath")
        if "path" not in self.imports:
            esm = re.search(r"^import\s", self.file.text, re.M)
            self.need('import path from "node:path";' if esm else 'const path = require("node:path");')
        stop = self.refuse(403)
        inner = full.replace(root, base, 1) if isinstance(expr, ir.Call) else full
        new_target = inner if isinstance(expr, ir.Call) and self.src(expr.func).endswith("resolve") else f"path.resolve({inner})"
        check = f"if (!{target}.startsWith({base} + path.sep)) {stop}"
        at, pad = self.statement(assign or call)
        if assign:
            end = self.data.find(b"\n", assign.b)
            if end < 0 or self.data[assign.b:end].strip() not in (b"", b";"):
                raise _Stop
            self.put((at, at), f"{pad}const {base} = path.resolve({root});\n")
            self.put(expr, new_target)
            self.put((end, end), f"\n{pad}{check}")
        else:
            self.put((at, at), f"{pad}const {base} = path.resolve({root});\n{pad}const {target} = {new_target};\n{pad}{check}\n")
            self.put(expr, target)
        return self.path_done()

    def path_done(self) -> Fix:
        # đi ngược về gốc ổ đĩa rồi xuống chính file test: file này chắc chắn có thật, nên mã chưa vá sẽ trả về nội dung
        up = '"../".repeat(20) + __filename.replaceAll("\\\\", "/").replace(/^\\w:/, "").slice(1)' if self.js else (
            '"../" * 20 + __file__.replace("\\\\", "/").split(":")[-1].lstrip("/")')
        return self.done("Đường dẫn được đưa về dạng tuyệt đối rồi kiểm tra còn nằm trong thư mục gốc. Ra ngoài thì từ chối.",
                         self.route_test("ra_ngoai_thu_muc", up, "đường dẫn ra ngoài thư mục bị từ chối", refused=True))

    # ---- XSS ----
    def fix_xss(self) -> Fix:
        what = self.f.obs.what
        if what == "return":
            back = [n for n in ir.walk(self.fn.body) if isinstance(n, ir.Return) and n.line == self.f.line and n.value is not None]
            if len(back) != 1:
                raise _Stop
            value = back[0].value.items[0] if isinstance(back[0].value, ir.Seq) else back[0].value
        elif self.calls() and (what.endswith("()")):
            value = self.sink_call().args[0]
        else:                                   # el.innerHTML = giá trị
            sets = [n for n in ir.walk(self.fn.body) if isinstance(n, ir.Assign) and n.line == self.f.line and isinstance(n.target, ir.Attr)]
            if len(sets) != 1:
                raise _Stop
            value, target = sets[0].value, sets[0].target
            fixed = "".join(x.value for x in self.flat(value) if isinstance(x, ir.Const) and isinstance(x.value, str))
            if target.name == "innerHTML" and "<" not in fixed:
                self.plain(self.assigned(value)[0])
                self.put((target.b - len(target.name), target.b), "textContent")
                return self.done("Nội dung được đưa vào trang dưới dạng chữ (textContent), nên thẻ HTML trong dữ liệu không chạy.")
        expr, _ = self.assigned(value)
        inner = [x for x in self.flat(expr) if not self.constant(x)]
        if not inner or len(inner) > 8:
            raise _Stop
        for x in inner:
            self.plain(x)
        name = self.escaper()
        for x in inner:
            self.put(x, f"{name}({self.src(x)})")
        return self.done("Mọi giá trị chèn vào HTML đều được đổi ký tự đặc biệt trước, nên trình duyệt hiện chúng dưới dạng chữ.",
                         self.route_test("the_html", "<b>a</b>", "thẻ HTML hiện ra dưới dạng chữ", escaped=True))

    def plain(self, node, seen=()) -> None:
        """Dừng nếu giá trị có thể đã là một đoạn HTML: đổi ký tự lần nữa thì trang hiện nguyên thẻ dưới dạng chữ."""
        if _TAG.search(self.src(node)):
            raise _Stop
        for n in ir.walk([node]):
            name = n.id if isinstance(n, ir.Name) else n.name if isinstance(n, ir.Attr) else ""
            if name and _MARKUP.search(name):
                raise _Stop
            if isinstance(n, ir.Call):
                called = n.func.name if isinstance(n.func, ir.Attr) else name or getattr(n.func, "id", "")
                for f in self.p.code:
                    for g in f.module.funcs.values() if f.module else ():
                        if g.name == called and re.search(_TAG.pattern + r"|\brender\w*\s*\(", "\n".join(f.lines[g.line - 1:g.end_line]), re.I):
                            raise _Stop
            if not isinstance(n, ir.Name) or n.id in seen:
                continue
            for x in ir.walk(self.fn.body):
                if isinstance(x, ir.Assign) and re.match(re.escape(n.id) + r"(?!\w)", self.src(x.target)):
                    self.plain(x.value, (*seen, n.id))
                elif isinstance(x, ir.Call) and isinstance(x.func, ir.Attr) and getattr(x.func.obj, "id", "") == n.id:
                    for arg in x.args:                  # rows.push("<li>..."), sb.append("<p>")
                        self.plain(arg, (*seen, n.id))

    def escaper(self) -> str:
        for name, (mod, member) in self.imports.items():
            if mod == "escape-html" or (mod, member) in (("html", "escape"), ("lodash", "escape"), ("he", "encode")):
                return name
        if self.js:
            if "escapeHtml" not in self.file.module.funcs:
                self.need("\n" + ESCAPE_JS)
            return "escapeHtml"
        if "html" in self.imports and self.imports["html"] == ("html", None):
            return "html.escape"
        if "escape" in self.imports or "escape" in self.names():
            raise _Stop
        self.need("from html import escape")
        return "escape"

    # ---- khóa lộ ----
    def fix_secret(self) -> Fix:
        s = self.f.secret
        if not s.span or not s.name:
            raise _Stop
        env = re.sub(r"\W", "_", snake(s.name)).upper().strip("_")
        before = self.data[:s.span[0]].decode("utf-8", "replace").rstrip()
        if before.endswith(("||", "??")) or re.search(r"\bor$", before) or re.search(r"(getenv|environ\.get)\([^)]*,$", before):
            self.put(s.span, '""')
        elif self.js:
            self.put(s.span, f"process.env.{env}")
        else:
            self.put(s.span, f'os.environ.get("{env}", "")')
            self.need_import("os", "import os")
        self.need(f"{env}=", "top", ".env.example")
        return self.done(f"Khóa được đọc từ biến môi trường {env}. Trước khi chạy lại, hãy đặt biến này trên máy chủ. Khóa cũ coi như đã lộ: "
                         "thu hồi và cấp khóa mới, vì nó vẫn còn trong lịch sử Git.", self.secret_test(env))

    def secret_test(self, env: str) -> str | None:
        name = posixpath.splitext(self.f.rel)[0].replace("/", ".")
        if self.js or self.f.qual != ir.MODULE or not name.replace(".", "").isidentifier():
            return None
        return (f"import importlib\n\nimport {name}\n\n\ndef test_{env.lower()}_doc_tu_bien_moi_truong(monkeypatch):\n"
                f'    monkeypatch.setenv("{env}", "gia-tri-thu")\n'
                f"    assert importlib.reload({name}).{self.f.secret.name} == \"gia-tri-thu\"\n")

    # ---- quyền sở hữu ----
    def current_user(self) -> str:
        """Biểu thức lấy mã người đang đăng nhập mà dự án đang dùng."""
        family = "javascript" if self.js else "python"
        if not self.js:
            for f in self.p.code:
                for fn in f.module.funcs.values() if f.lang == "python" else ():
                    if fn.params or fn.cls or fn.kind != "function" or not re.search(r"user", fn.name) or len(fn.body) != 1:
                        continue
                    back = fn.body[0]
                    if isinstance(back, ir.Return) and back.value is not None and any(
                            re.fullmatch(rx, self.p.source(f.rel, back.value)) for rx in _OWNER_EXPR["python"]):
                        if f.rel != self.f.rel and fn.name not in self.imports:
                            self.need(f"from {self.module_name(f.rel)} import {fn.name}")
                        return f"{fn.name}()"
        best = {}
        for f in self.p.code:
            if (f.lang in JS_LANGS) == self.js:
                for rx in _OWNER_EXPR[family]:
                    for m in re.finditer(rx, f.text):
                        best[m.group()] = best.get(m.group(), 0) + (100 if f.rel == self.f.rel else 1)
        if not best:
            raise _Stop
        expr = max(best, key=best.get)
        head = expr.split(".")[0].split("[")[0]
        if self.js:
            if "req" not in {p.name for p in self.fn.params}:
                raise _Stop
        elif head not in self.imports:
            mod = "flask_login" if head == "current_user" else "flask"
            self.need(f"from {mod} import {head}")
        return expr

    def module_name(self, rel: str) -> str:
        for f in self.p.code:
            for mod, _ in f.module.imports.values() if f.lang == "python" else ():
                if not mod.startswith(".") and self.p.resolve(f.rel, mod) == rel and self.p.resolve(self.f.rel, mod) == rel:
                    return mod
        name = posixpath.splitext(rel)[0].replace("/", ".")
        if self.p.resolve(self.f.rel, name) != rel:
            raise _Stop
        return name

    def fix_idor(self) -> Fix:
        q = self.f.obs.query
        calls = [c for c in self.calls() if c.args or c.kwargs]
        for call in calls:
            arg = call.args[0] if call.args else None
            if arg is not None and isinstance(arg, (ir.Const, ir.Concat, ir.Name)):
                try:
                    expr, _ = self.assigned(arg)
                except _Stop:
                    continue
                parts = self.flat(expr)
                if re.search(r"\bwhere\b", "".join(x.value for x in parts if isinstance(x, ir.Const) and isinstance(x.value, str)), re.I):
                    return self.owner_sql(call, arg, expr, parts, q)
        for call in calls:
            done = self.owner_orm(call, q)
            if done:
                return done
        raise _Stop

    def owner_sql(self, call, arg, expr, parts, q) -> Fix:
        old, params = self.params_of(call)
        if not params:
            raise _Stop
        text = "".join(x.value if isinstance(x, ir.Const) else "\0" for x in parts)
        m = re.search(r"\bwhere\b(.*?)(?=\s+(?:group\s+by|order\s+by|limit|returning|for\s+update)\b|\s*;?\s*$)", text, re.I | re.S)
        if not m or re.search(r"\bor\b|\bunion\b|\bjoin\b|\bselect\b", m.group(1), re.I):
            raise _Stop
        mark = "$" if re.search(r"\$\d", text) else "%s" if "%s" in text else "?" if "?" in text else None
        if mark is None:
            raise _Stop
        user = self.current_user()
        if mark == "$":
            top = max(int(x) for x in re.findall(r"\$(\d+)", text))
            at, hold = len(params), f"${top + 1}"
        else:
            at, hold = text.count(mark, 0, m.end(1)), mark
        text = f"{text[:m.end(1)]} AND {q.owner_col} = {hold}{text[m.end(1):]}"
        nodes = [x for x in parts if not isinstance(x, ir.Const)]
        pieces = []
        for i, chunk in enumerate(text.split("\0")):
            if i:
                pieces.append(nodes[i - 1])
            pieces.append(chunk)
        self.put(expr, self.template(pieces, self.src(expr)))
        params.insert(at, user)
        self.put(old, self.box(params))
        return self.owner_done(q)

    def owner_orm(self, call, q) -> Fix | None:
        name = call.func.name if isinstance(call.func, ir.Attr) else getattr(call.func, "id", "")
        obj = call.func.obj if isinstance(call.func, ir.Attr) else None
        django = self.f.route is not None and self.f.route.framework == "Django"
        if django and call.kwargs and name in ("get", "filter", "get_object_or_404", "get_list_or_404"):
            last = max(call.kwargs.values(), key=lambda v: v.b)
            col = q.owner_col.removesuffix("_id")
            self.put((last.b, last.b), f", {col}=" + ("self.request.user" if self.fn.cls else "request.user"))
            return self.owner_done(q)
        if not self.js and obj is not None and isinstance(obj, ir.Attr) and obj.name == "query":
            tail = {"get": "first", "get_or_404": "first_or_404"}.get(name)
            if tail and len(call.args) == 1:
                user = self.current_user()
                self.put(call, f"{self.src(obj)}.filter_by(id={self.src(call.args[0])}, {q.owner_col}={user}).{tail}()")
                return self.owner_done(q)
            if name == "filter_by" and call.kwargs:
                last = max(call.kwargs.values(), key=lambda v: v.b)
                self.put((last.b, last.b), f", {q.owner_col}={self.current_user()}")
                return self.owner_done(q)
        if self.js and obj is not None and len(call.args) == 1:
            if name in ("findById", "findByIdAndDelete"):
                user, new = self.current_user(), "findOne" if name == "findById" else "findOneAndDelete"
                self.put(call, f"{self.src(obj)}.{new}({{ _id: {self.src(call.args[0])}, {q.owner_col}: {user} }})")
                return self.owner_done(q)
            if name == "findByPk":
                self.put(call, f"{self.src(obj)}.findOne({{ where: {{ id: {self.src(call.args[0])}, {q.owner_col}: {self.current_user()} }} }})")
                return self.owner_done(q)
        return None

    def owner_done(self, q) -> Fix:
        r = self.f.route
        test = None
        login = self.login_as("-1")
        if r is not None and login and "<" in r.path and r.method.split(",")[0] == "GET":
            url = re.sub(r"<[^>]+>", "1", r.path)
            test = (f"def test_{self.fn.name}_nguoi_khac_khong_xem_duoc(client):\n"
                    f'    """Đăng nhập bằng một người không sở hữu bản ghi số 1 thì không nhận được dữ liệu."""\n{login}'
                    f'    assert client.get("{url}").status_code in (403, 404)\n')
        return self.done(f"Truy vấn có thêm điều kiện {q.owner_col} bằng mã người đang đăng nhập, nên bản ghi của người khác coi như không tồn tại.", test)

    # ---- giải tuần tự, JWT, debug ----
    def fix_deser(self) -> Fix:
        call = self.sink_call()
        if not isinstance(call.func, ir.Attr) or self.src(call.func) not in ("yaml.load", "yaml.unsafe_load", "yaml.full_load") or not call.args:
            raise _Stop
        self.put(call, f"yaml.safe_load({self.src(call.args[0])})")
        return self.done("yaml.safe_load chỉ dựng kiểu dữ liệu thường, không tạo đối tượng tùy ý.")

    def fix_jwt(self) -> Fix:
        for call in self.calls():
            opts = call.kwargs.get("options")
            name = self.src(call.func)
            if "jwt" not in name.lower() or not call.args:
                continue
            key, alg = self.signing_key()
            if self.js and name.endswith(".decode") and len(call.args) == 1:
                self.put(call, f"{name.removesuffix('decode')}verify({self.src(call.args[0])}, {key}, {{ algorithms: [{alg}] }})")
                return self.done("Token được kiểm chữ ký bằng đúng khóa đã dùng để ký. Token sai sẽ ném lỗi, hãy chắc chắn nơi gọi có bắt lỗi.")
            if not self.js and opts is not None:
                self.put(call, f"{name}({self.src(call.args[0])}, {key}, algorithms=[{alg}])")
                return self.done("Token được kiểm chữ ký bằng đúng khóa đã dùng để ký. Token sai sẽ ném jwt.InvalidTokenError.")
        raise _Stop

    def signing_key(self) -> tuple[str, str]:
        """Khóa và thuật toán lấy từ chỗ dự án ký token, chỉ khi dùng lại được ngay trong file này."""
        for fn in self.file.module.funcs.values():
            for n in ir.walk(fn.body):
                if isinstance(n, ir.Call) and len(n.args) >= 2 and self.src(n.func) in ("jwt.encode", "jwt.sign", "jsonwebtoken.sign"):
                    key = self.src(n.args[1])
                    root = re.match(r"\w+", key)
                    if isinstance(n.args[1], ir.Const) or not root or root.group() in {p.name for p in fn.params}:
                        continue
                    if root.group() not in self.imports and self.e.global_(self.f.rel, root.group()) is None and root.group() not in ("process", "app"):
                        continue
                    alg = n.kwargs.get("algorithm")
                    return key, self.src(alg) if isinstance(alg, ir.Const) else '"HS256"'
        raise _Stop

    def fix_debug(self) -> Fix:
        for call in self.calls():
            flag = call.kwargs.get("debug")
            if isinstance(flag, ir.Const) and flag.value is True:
                return self.debug_env(flag)
        sets = [n for n in ir.walk(self.fn.body) if isinstance(n, ir.Assign) and n.line == self.f.line and isinstance(n.value, ir.Const)]
        if len(sets) != 1:
            raise _Stop
        return self.debug_env(sets[0].value)

    def debug_env(self, node) -> Fix:
        self.need_import("os", "import os")
        self.put(node, 'os.environ.get("APP_DEBUG") == "1"')
        return self.done("Chế độ gỡ lỗi mặc định tắt. Khi cần trên máy phát triển thì đặt biến môi trường APP_DEBUG=1.")

    # ---- test kèm theo ----
    def login_as(self, user: str) -> str:
        """Dòng đặt phiên đăng nhập trong test Flask, khi dự án giữ mã người dùng trong session."""
        if self.js or self.f.route is None or self.f.route.framework != "Flask":
            return ""
        keys = [m for f in self.p.code for m in re.findall(r"session(?:\[|\.get\()['\"](user_id|uid)['\"]", f.text)]
        return f'    with client.session_transaction() as phien:\n        phien["{keys[0]}"] = {user}\n' if keys else ""

    def route_test(self, slug: str, value: str, doc: str, refused: bool = False, escaped: bool = False) -> str | None:
        """Test cho endpoint: giá trị biên phải được xử lý êm, không gây lỗi máy chủ."""
        r = self.f.route
        name = next((m.group(1) for x in self.f.proof.get("sources", ()) if (m := re.search(r"(?:args|query)(?:\.|\[['\"])(\w+)", x))), None)
        if r is None or name is None or r.method.split(",")[0] not in ("GET", "ANY") or re.search(r"[<:{]", r.path):
            return None
        if self.js:
            url = f"{r.path}?{name}="
            check = 'assert.ok(!(await res.text()).includes("<b>a</b>"));' if escaped else "assert.ok(res.status < 500);" if not refused \
                else "assert.ok([400, 403, 404].includes(res.status));"
            return (f'const assert = require("node:assert");\nconst test = require("node:test");\nconst app = require("./{posixpath.basename(self.f.rel)}");\n\n'
                    f'test("{doc}", async () => {{\n  const server = app.listen(0);\n  try {{\n'
                    f"    const res = await fetch(`http://127.0.0.1:${{server.address().port}}{url}${{encodeURIComponent({value if refused else json.dumps(value)})}}`);\n"
                    f"    {check}\n  }} finally {{\n    server.close();\n  }}\n}});\n")
        if r.framework not in ("Flask", "FastAPI"):
            return None
        how = "query_string" if r.framework == "Flask" else "params"
        body = "res.get_data(as_text=True)" if r.framework == "Flask" else "res.text"
        check = f'assert "<b>a</b>" not in {body}' if escaped else "assert res.status_code in (400, 403, 404)" if refused else "assert res.status_code < 500"
        login = self.login_as("1") if r.auth else ""
        if r.auth and not login:
            return None
        return (f'def test_{self.fn.name}_{slug}(client):\n    """{doc[0].upper() + doc[1:]}."""\n{login}'
                f'    res = client.get("{r.path}", {how}={{"{name}": {value if refused else json.dumps(value, ensure_ascii=False)}}})\n    {check}\n')
