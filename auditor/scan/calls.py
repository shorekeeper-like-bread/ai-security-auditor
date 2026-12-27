"""Ý nghĩa của lời gọi hàm và phép so sánh: nguồn, điểm nhạy cảm, lớp làm sạch, phép kiểm."""
import re
from dataclasses import replace

from ..index import ir
from . import catalog
from .values import (DANGER, MISSING, NOTHING, Facts, Proof, Val, join, merge, pattern_guards, pattern_removes, rules_without)

ALL = (*DANGER, "ssrf")
_SQL = re.compile(r"^[\s(]*(select|insert|update|delete|create|drop|alter|with|replace|merge|exec|call|truncate|pragma)\b", re.I)
_DB_LIB = re.compile(r"sqlite3|psycopg|pymysql|MySQLdb|mysql|\bpg\b|asyncpg|sqlalchemy|django\.db|knex|sequelize|cx_Oracle|pyodbc|"
                     r"mssql|oracledb|prisma|typeorm|java\.sql|PDO|mysqli|DB\b|SqlCommand|JdbcTemplate|EntityManager")
_DB_NAME = re.compile(r"^(db|dbh|conn|cur|curs|cursor|pool|client|connection|session|engine|tx|trx|sql|database|knex|sequelize|pdo|stmt|"
                      r"em|entityManager|jdbc\w*|mysqli|wpdb|st|statement|\w*(Db|DB|Conn|Connection|Pool|Repository|_db|_conn|_cursor|DbContext))$")
_NUM_PRED = {"isdigit", "isnumeric", "isdecimal"}
_WORD_PRED = {"isalnum", "isalpha", "isidentifier"}
_MUTATE = {"Add": "[]", "AddRange": "[+]", "addAll": "[+]", "append": "[]", "push": "[]", "add": "[]", "insert": "[]", "unshift": "[]", "extend": "[+]"}
_KEEP_TEXT = {"strip", "lstrip", "rstrip", "lower", "upper", "trim", "trimStart", "trimEnd", "toLowerCase", "toUpperCase", "toString",
              "dedent", "str", "String", "encode", "decode", "title", "normalize", "text", "valueOf"}
_SAME = {"list", "tuple", "set", "frozenset", "sorted", "Set", "Object.freeze", "Array.from", "reversed", "dict", "Object.assign",
         "Map", "asyncio.wait_for", "asyncio.to_thread", "Promise.resolve", "Object.values"}
_NORM = {"os.path.realpath", "os.path.abspath", "os.path.normpath", "path.resolve", "path.normalize", "path.join",
         "path.posix.join", "path.posix.normalize", "path.posix.resolve", "fs.realpathSync", "fs.promises.realpath",
         "Path.GetFullPath", "realpath"}
_JPATH = {"getCanonicalPath", "getCanonicalFile", "normalize", "toRealPath"}
_LOGGED_IN = re.compile(r"(^|\.|_)((authenticated|logged_?in|signed_?in|active|current)_?(users?|accounts?|sessions?)|((user|login|auth)_?)?sessions?(_?(store|map|cache))?)$", re.I)
_TOKEN = re.compile(r"cookie|header|authori[sz]ation|token|session", re.I)
_SHELL = re.compile(r"^\s*(cmd(\.exe)?\s+/c|(/bin/)?(ba|z|da)?sh\s+-c|powershell|pwsh)", re.I)


def tail(path: str) -> str:
    return path.rsplit(".", 1)[-1]


class Calls:
    # ================= lời gọi =================
    def call(self, n: ir.Call, s, fr) -> Val:
        func = n.func
        obj = name = None
        if isinstance(func, ir.Name) and func.id[:1] == "%" and func.id != "%jsx":
            return self.lowered(func.id, n, s, fr)
        if isinstance(func, ir.Attr):
            obj, name = self.x(func.obj, s, fr), func.name
        args, star = [], False
        fv = None
        if name in ("get", "from") and fr.js and n.args and _LOGGED_IN.search(self.p.source(fr.rel, func.obj)):
            token = self.x(n.args[0], s, fr)
            if token.path == "req:express" or any(_TOKEN.search(t.src.label) for t in token.taints):
                return Val(ident=True, path="session.user")     # tra kho người đang đăng nhập bằng token của yêu cầu
        if obj is not None:
            keyed = self.keyed_read(obj, name, n, s, fr)
            if keyed is not None:
                return keyed
            if obj.ref or (obj.fields and name in obj.fields) or (obj.vid, name) in s.heap:
                fv = self.attr(obj, name, s, fr, n.line)
        elif not isinstance(func, ir.Name) or func.id != "%jsx":
            fv = self.x(func, s, fr)
        for a in n.args:
            v = self.x(a, s, fr)
            if isinstance(a, ir.Star):
                star = True
                inner = self.contents(v, s)
                if inner.items is not None:
                    args += inner.items
                elif inner.fields is None:
                    args.append(self.element(inner, s, fr, n.line))
            else:
                args.append(v)
        kwargs = {k: self.x(v, s, fr) for k, v in n.kwargs.items()}
        if s.dead_end:
            return NOTHING
        if fv is not None and fv.ref and fv.ref[0] in ("f", "c", "i"):
            return self.call_value(fv, args, kwargs, n, s, fr, name or "")
        if name in ("call", "apply") and obj is not None and obj.ref and obj.ref[0] == "f":
            return self.call_value(obj, args[1:], kwargs, n, s, fr, name)
        path = self.call_path(obj, name, fv)
        return self.library(path, obj, name, args, kwargs, n, s, fr, star)

    def lowered(self, kind: str, n, s, fr) -> Val:
        """Các cú pháp riêng mà bộ dựng Java, C#, PHP quy về một tên bắt đầu bằng %."""
        if kind == "%throw":
            s.dead_end = True
            return NOTHING
        if kind == "%typed":
            return self.typed(fr.rel, n.args[0].value, "") or Val(opaque="trường của lớp")
        args = [self.x(a, s, fr) for a in n.args]
        if kind == "%num" and args:
            v = args[0]
            return v if v.is_const else v.cleaned(ALL, Proof("numeric_cast", fr.rel, n.line)).copy(opaque="", vid=None)
        t, o = self.flat(args, s)
        return Val(taints=t, opaque=o or "giá trị")

    @staticmethod
    def call_path(obj, name, fv) -> str:
        if obj is not None:
            base = obj.path or ("%text" if isinstance(obj.const, str) else "?")
            return f"{base}.{name}"
        return (fv.path if fv is not None and fv.path else "?") or "?"

    def keyed_read(self, obj: Val, name: str, n, s, fr) -> Val | None:
        """request.args.get('q'), session.get('user_id'): đọc một khóa hằng cũng như đọc thuộc tính."""
        if name not in ("get", "getlist", "getall", "pop", "getone", "param") or not n.args or obj.ref:
            return None
        if not (obj.keyed or obj.ident or (obj.fields is not None) or fr.lang.identity((obj.path or "?") + ".user_id")):
            return None
        if fr.lang.remote(f"{obj.path}.{name}()"):
            return None
        key = self.x(n.args[0], s, fr)
        if not key.is_const and not obj.keyed and obj.fields is None:
            return None
        if fr.js and obj.path and fr.lang.sinks(f"{obj.path}.{name}"):
            return None
        out = self.index(obj, key, s, fr, n.line)
        default = n.args[1] if len(n.args) > 1 else n.kwargs.get("default")
        if obj.fields is not None and not obj.keyed and key.is_const and str(key.const) not in obj.fields:
            out = NOTHING
        kind = n.kwargs.get("type")
        if isinstance(kind, ir.Name) and kind.id in ("int", "float"):
            out = out.cleaned(ALL, Proof("numeric_cast", fr.rel, n.line))
        if default is not None:
            d = self.x(default, s, fr)
            if not (d.is_const and d.const is None):
                out = join(out, d) if not d.is_const else out
        return out

    def call_value(self, fv: Val, args, kwargs, n, s, fr, name) -> Val:
        kind, rel, *rest = fv.ref
        if kind == "c":
            model = self.model_call(fv, "()", args, kwargs, n, s, fr)
            return model if model is not None else self.construct(fv, args, kwargs, n, s, fr)
        if kind == "i":
            hit = self.find_method(rel, rest[0], "__call__")
            if not hit:
                t, o = self.flat([*args, *kwargs.values()], s)
                return Val(taints=t, opaque=o or "đối tượng").doubt(unknown=name or rest[0])
            return self.invoke(hit[0], self.p.files[hit[0]].module.funcs[hit[1]], args, kwargs, n, s, fr, fv)
        fn = self.p.files[rel].module.funcs[rest[0]]
        extra = fv.args or {}
        closure = extra.get("closure")
        if closure is not None and rel == fr.rel and fn.parent == fr.fn.qual:
            closure = s.vars if fr.closure is None else {**fr.closure, **s.vars}
        this = extra.get("this")
        if this is None and fn.cls:
            this = self.instance(rel, fn.cls)
        if this is None and fn.parent and fr.this is not None:
            this = fr.this
        return self.invoke(rel, fn, args, kwargs, n, s, fr, this, closure)

    def callbacks(self, args, values, n, s, fr) -> Val | None:
        """Chạy các hàm được truyền làm đối số, vì thư viện sẽ gọi lại chúng."""
        out = None
        for a in args:
            if a.ref and a.ref[0] == "f":
                out = join(out, self.call_value(a, values, {}, n, s, fr, "callback"))
        s.dead_end = False      # hàm gọi lại thoát không có nghĩa là hàm bao ngoài thoát
        return out

    def library(self, path, obj, name, args, kwargs, n, s, fr, star) -> Val:
        lang = fr.lang
        short = name or tail(path)
        if lang.exits(path):
            s.dead_end = True
            return NOTHING
        hooked = self.on_call(path, obj, name, args, kwargs, n, s, fr)
        if hooked is not None:
            return hooked
        self.edge_out(fr, path, n)
        sunk = self.check_sinks(path, obj, name, args, kwargs, n, s, fr)
        data = self.data_call(path, obj, name, args, kwargs, n, s, fr)
        if data is not None:
            values = [Val(opaque="lỗi"), data]
            self.callbacks(args, values, n, s, fr)
            return data
        if sunk:
            self.callbacks(args, [Val(const=None), Val(opaque=f"kết quả của {short}()"), Val(opaque="kết quả")], n, s, fr)
            keep = [r for r in sunk if r in ("deser", "eval", "xss")]
            t, o = self.flat([*args, obj], s)
            fixed = sunk == ["path"] and not t and not o        # file đi kèm mã nguồn, không phải dữ liệu lạ
            return Val(path=f"{path}()", taints=t if keep else (), opaque="" if fixed else f"kết quả của {short}()", args=(args, kwargs))
        key = args[0].const if args and isinstance(args[0].const, str) else None
        if fr.lang.remote(path + "()"):
            got = self.from_path(fr, path + "()", None, n.line)
            if key and len(key) < 60 and got.taints:        # request.getParameter("q") dễ hiểu hơn request.getParameter()
                t = got.taints[0]
                got.taints = (t.replace(src=replace(t.src, label=f'{t.src.label[:-1]}"{key}")')),)
            return got
        if fr.lang.local(path + "()"):
            return self.from_path(fr, path + "()", None, n.line)
        if fr.lang.identity(path + "()") or key and fr.lang.identity(f"{path}({key})") or path in ("jwt.decode", "jose.jwt.decode", "jsonwebtoken.verify", "jose.jwtVerify"):
            return Val(ident=True, path=path + "()")
        special = self.special(path, obj, name, args, kwargs, n, s, fr)
        if special is not None:
            return special
        inputs = [*([obj] if obj is not None else []), *args, *kwargs.values()]
        for rule in lang.clean(path):
            return self.cleaned_call(rule, path, obj, args, kwargs, n, s, fr)
        if obj is not None and obj.ident:
            return Val(ident=True, path=obj.path and f"{obj.path}.{name}()")
        absorbs, passes = lang.absorb(path), lang.passes(path)
        got = self.callbacks(args, [self.callback_arg(obj, args, s, fr, n)] * 2, n, s, fr) if any(
            a.ref and a.ref[0] == "f" for a in args) else None
        rows = obj.rows if obj is not None else args[0].rows if fr.php and args else None       # mysqli_fetch_assoc($kq)
        if absorbs and not (passes and obj is not None and obj.taints):
            trusted = self.from_path(fr, path, None, n.line)
            return Val(path=f"{path}()", opaque=trusted.opaque and f"kết quả của {short}()", args=(args, kwargs), rows=rows)
        if passes:
            t, o = self.flat(inputs, s)
            if got is not None and name in ("map", "then", "flatMap", "reduce"):
                t, o = self.flat([got], s)
                return Val(elem=got if name != "then" else None, taints=t, opaque=o) if name != "then" else got
            v = Val(path=f"{path}()", taints=t, opaque=o, args=(args, kwargs), rows=rows, at=(fr.rel, n.line),
                    norm=path in _NORM or bool(obj and obj.norm))
            src = obj if obj is not None and name in _KEEP_TEXT else args[0] if args and tail(path) in _KEEP_TEXT else None
            if src is not None:
                v.parts, v.composed, v.norm = src.parts, src.composed, src.norm
                if isinstance(src.const, str):
                    v.const = src.const
                if src.path == "pathlib.Path()":
                    v.path = src.path
            return v
        return self.unknown_call(path, obj, name, args, kwargs, inputs, n, s, fr, got)

    def callback_arg(self, obj, args, s, fr, n) -> Val:
        base = obj if obj is not None else next((a for a in args if not a.ref), None)
        return self.element(base, s, fr, n.line) if base is not None else Val(opaque="tham số của hàm gọi lại")

    def unknown_call(self, path, obj, name, args, kwargs, inputs, n, s, fr, got) -> Val:
        """Không có trong danh mục: thử method trùng tên trong dự án, nếu không có thì coi là hàm lạ."""
        short = name or tail(path)
        opaque_recv = obj is not None and obj.path is None and not obj.taints and not obj.is_const and obj.fields is None
        cands = self.methods.get(name, []) if opaque_recv and not catalog_common(name) else []
        if 1 <= len(cands) <= 3:
            out = None
            for rel, qual, cls in cands:
                fn = self.p.files[rel].module.funcs[qual]
                v = self.invoke(rel, fn, args, kwargs, n, s, fr, self.instance(rel, cls))
                self.edges[fr.rel, fr.fn.qual, rel, qual] = (n.line, "likely" if len(cands) == 1 else "ambiguous")
                out = join(out, v if len(cands) == 1 else v.doubt(weak=f"có {len(cands)} hàm cùng tên {name}()"))
            s.dead_end = False
            return out
        t, o = self.flat(inputs, s)
        v = Val(path=f"{path}()" if not path.startswith("?") else None, taints=t, args=(args, kwargs), at=(fr.rel, n.line),
                opaque=f"kết quả của {short}()", rows=obj.rows if obj is not None else None)
        guards = {a.vid: a.doubt(weak=f"đã qua phép kiểm {short}() mà phần mềm chưa đọc được") for a in inputs if a.taints}
        if v.taints and not path.startswith(("%text", "%regex")):
            v = v.doubt(unknown=short)
        if guards:
            v.cond = (Facts(guards), Facts(guards))
        return v

    def edge_out(self, fr, path, n) -> None:
        if not path.startswith(("?", "%")):
            self.edges.setdefault((fr.rel, fr.fn.qual, None, path.removesuffix("()")[:120]), (n.line, "external"))

    def cleaned_call(self, rule, path, obj, args, kwargs, n, s, fr) -> Val:
        inputs = args or ([obj] if obj is not None else [])
        t, o = self.flat([*inputs, *kwargs.values()] if obj is None or args else [obj], s)
        proof = Proof(rule["kind"], fr.rel, n.line, tail(path))
        v = Val(taints=t, opaque="" if rule["kind"] == "numeric_cast" else o, path=f"{path}()", args=(args, kwargs),
                at=(fr.rel, n.line)).cleaned(rule["rules"], proof)
        if rule.get("raises") and args and args[0].taints:       # int(x) không báo lỗi thì chính x cũng là số
            s.facts[args[0].vid] = s.see(args[0]).cleaned(rule["rules"], proof)
        if rule["kind"] == "numeric_cast" and args and isinstance(args[0].const, (int, float)):
            v.const = args[0].const
        return v

    # ================= hàm có ý nghĩa riêng =================
    def special(self, path, obj, name, args, kwargs, n, s, fr) -> Val | None:
        proof = Proof("pattern", fr.rel, n.line)
        first = args[0] if args else None
        if obj is not None and name in _MUTATE and (obj.items is not None or obj.elem is not None or (obj.vid, "[]") in s.heap
                                                    or path.startswith(("list()", "set()", "Set()", "ArrayList()", "List()", "LinkedList()", "HashSet()"))):
            cur = self.contents(obj, s)
            new = args[-1:] if _MUTATE[name] == "[]" else None
            if new is None:
                inner = self.contents(first, s) if first is not None else NOTHING
                new = inner.items if inner.items is not None else [self.element(inner, s, fr, n.line)]
            items = [*cur.items, *new] if cur.items is not None and len(cur.items) < 60 else None
            elem = cur.elem
            if items is None:
                for v in new:
                    elem = join(elem, v)
            s.heap[obj.vid, "[]"] = Val(items=items, elem=elem, at=cur.at)
            return NOTHING
        if obj is not None and re.search(r"String(Builder|Buffer)\(\)$", obj.path or "") and not fr.js:
            text = s.heap.get((obj.vid, "%text")) or (obj.args[0][0] if isinstance(obj.args, tuple) and obj.args[0] and not isinstance(
                obj.args[0][0].const, int) else Val(const=""))
            if name in ("append", "Append", "AppendLine", "AppendFormat", "insert", "Insert") and args:
                s.heap[obj.vid, "%text"] = self.glue([text, *args[-1:]], s, fr, n)
                return obj
            if name == "toString":
                return text
        if fr.bare and name in _JPATH and obj is not None or name == "resolve" and fr.bare and obj is not None or path in ("Paths.get", "Path.of"):
            inputs = [*([obj] if obj is not None and name not in ("get", "of") else []), *args]
            t, o = self.flat(inputs, s)
            return Val(taints=t, opaque=o, norm=name in _JPATH, args=(args, kwargs), at=(fr.rel, n.line),
                       path="File().getCanonicalPath()" if name == "getCanonicalPath" else "%path")
        if name in ("update", "setdefault") and obj is not None and obj.fields is not None and first is not None:
            for k, v in {**(first.fields or {}), **kwargs}.items():
                s.heap[obj.vid, k] = v
            return NOTHING
        if name == "join" and obj is not None and not path.startswith(("os.path", "path.")):
            sep, seq = (obj, first) if not fr.js else (first, obj)
            if seq is None:
                return None
            seq = self.contents(seq, s)
            items = [s.see(i) for i in seq.items] if seq.items is not None else [seq.elem] if seq.elem is not None else [seq]
            glue = sep.const if sep is not None and isinstance(sep.const, str) else ","
            parts: list = []
            for i, v in enumerate(items):
                if i:
                    parts.append(glue)
                parts += [str(v.const)] if v.is_const and v.const is not None else v.parts or [v]
            t, o = self.flat(items, s)
            const = "".join(parts) if parts and all(isinstance(p, str) for p in parts) and seq.items is not None else MISSING
            return Val(taints=t, opaque=o, parts=parts, const=const, composed=(fr.rel, n.line), at=(fr.rel, n.line))
        if name in ("replace", "replaceAll") and obj is not None and len(args) > 1 or path == "re.sub" and len(args) > 2:
            return self.replaced(path, obj, args, n, s, fr)
        if path in _SAME or name in ("copy", "values") and obj is not None and (obj.items is not None or obj.fields is not None):
            src = first if first is not None else obj
            if src is None:
                return Val(items=[], at=(fr.rel, n.line)) if path != "dict" else Val(fields=dict(kwargs))
            src = self.contents(src, s)
            return src.copy(vid=None, cond=None, fields={**(src.fields or {}), **kwargs} if src.fields is not None or kwargs else None)
        if path in ("dict", "Object.create"):
            return Val(fields=dict(kwargs))
        if path == "Object.keys" and first is not None and first.fields is not None or name == "keys" and obj is not None and obj.fields:
            return Val(items=[Val(const=k) for k in (first if path == "Object.keys" else obj).fields])
        if path == "getattr" and len(args) > 1 and args[1].is_const:
            return self.attr(args[0], str(args[1].const), s, fr, n.line)
        if name in ("resolve", "absolute") and obj is not None and (obj.path or "").startswith("pathlib.") or path in _NORM:
            t, o = self.flat(args or [obj], s)
            return Val(taints=t, opaque=o, norm=True, args=(args, kwargs), at=(fr.rel, n.line),
                       path="pathlib.Path()" if name in ("resolve", "absolute") else f"{path}()",
                       parts=args[0].parts if args and len(args) == 1 else None)
        if path.startswith("pathlib.") and name in ("Path", "PurePath", "joinpath", "with_name", "PosixPath", "PurePosixPath") or path in (
                "pathlib.Path", "pathlib.PurePath"):
            t, o = self.flat([*([obj] if obj is not None else []), *args], s)
            return Val(taints=t, opaque=o, path="pathlib.Path()", at=(fr.rel, n.line))
        if name == "relative_to" and obj is not None and obj.taints and obj.norm:
            s.facts[obj.vid] = obj.cleaned(["path"], Proof("path_containment", fr.rel, n.line))
            return obj
        if path in ("Promise.all", "asyncio.gather"):
            return first if path == "Promise.all" else Val(items=args)
        return self.predicate(path, obj, name, args, n, s, fr, proof)

    def glue(self, items, s, fr, n) -> Val:
        parts: list = []
        for v in items:
            parts += [str(v.const)] if v.is_const and v.const is not None else v.parts or [v]
        t, o = self.flat(items, s)
        const = "".join(parts) if all(isinstance(p, str) for p in parts) else MISSING
        composed = next((v.composed for v in items if v.composed), None)
        if composed is None and const is MISSING:
            composed = (fr.rel, n.line)
        return Val(taints=t, opaque=o, parts=parts[:80], const=const, composed=composed, at=(fr.rel, n.line))

    def predicate(self, path, obj, name, args, n, s, fr, proof) -> Val | None:
        """Các phép kiểm trả về đúng hoặc sai, cho biết thêm về giá trị được kiểm."""
        first = args[0] if args else None

        def verdict(yes=None, no=None, auth=None) -> Val:
            return Val(cond=(Facts({v.vid: v for v in yes or ()}, auth), Facts({v.vid: v for v in no or ()})), path=f"{path}()",
                       args=(args, {}), at=(fr.rel, n.line))
        if obj is not None and obj.taints:
            if name in _NUM_PRED:
                return verdict([obj.cleaned(ALL, Proof("numeric_cast", fr.rel, n.line))])
            if name in _WORD_PRED:
                return verdict([obj.cleaned(DANGER, proof)])
        regex, subject, full, start = None, None, False, False
        if path.startswith("re.") and name in ("match", "fullmatch", "search") and len(args) > 1:
            regex, subject, full, start = args[0].const, args[1], name == "fullmatch", name == "match"
        elif obj is not None and obj.path in ("re.compile()", "%regex", "RegExp()", "Regex()", "Pattern.compile()") and first is not None and name in (
                "match", "fullmatch", "search", "test", "exec"):
            pat = obj.args[0][0] if obj.args and obj.args[0] else NOTHING
            regex, subject, full, start = pat.const, first, name == "fullmatch", name == "match"
        elif fr.js and name in ("match", "search") and first is not None and first.path in ("%regex", "RegExp()"):
            regex, subject = first.args[0][0].const, obj
        elif fr.bare and (name == "matches" and obj is not None and first is not None and obj.taints or path == "Pattern.matches" and len(args) > 1):
            regex, subject, full = first.const, args[1] if path == "Pattern.matches" else obj, True
        if subject is not None:
            safe = pattern_guards(regex, full, start) if isinstance(regex, str) else None
            t, o = self.flat([subject], s)
            if safe:
                good = subject.cleaned(sorted(safe), Proof("pattern", fr.rel, n.line, regex[:60]))
                return Val(taints=good.taints, opaque=o, cond=(Facts({subject.vid: good}), Facts()), path="%match")
            lax = subject.doubt(weak="mẫu kiểm tra chưa loại hết ký tự nguy hiểm")
            return Val(taints=t, opaque=o, cond=(Facts({subject.vid: lax}), Facts({subject.vid: lax})), path="%match")
        if path in ("Number.isInteger", "Number.isSafeInteger", "Number.isFinite", "isFinite") and first is not None:
            return verdict([first.cleaned(ALL, Proof("numeric_cast", fr.rel, n.line))])
        if path in ("isNaN", "Number.isNaN") and first is not None:
            return verdict(no=[first.cleaned(ALL, Proof("numeric_cast", fr.rel, n.line))])
        if path == "isinstance" and len(args) > 1 and self.numeric_type(args[1]):
            return verdict([first.cleaned(ALL, Proof("numeric_cast", fr.rel, n.line))])
        if name == "is_relative_to" and obj is not None and obj.taints:
            return verdict([self.contained(obj, n, fr)])
        if name in ("startswith", "startsWith") and obj is not None and (obj.path or "").startswith("path.relative") and obj.args:
            target = obj.args[0][-1]
            return verdict(no=[target.cleaned(["path"], Proof("path_containment", fr.rel, n.line))])
        if name in ("startswith", "startsWith") and obj is not None and obj.taints and first is not None:
            text = first.text or ""
            ends = obj.path == "%path" or text.endswith(("/", "\\")) or first.parts and isinstance(first.parts[-1], Val) and first.parts[-1].path in (
                "os.sep", "path.sep", "os.path.sep", "File.separator", "Path.DirectorySeparatorChar", "DIRECTORY_SEPARATOR")
            if first.taints or not (first.parts or first.is_const or first.path or first.opaque):
                return None
            if text.startswith(("http://", "https://")):
                ok = re.match(r"https?://[^/\0]+/", text)
                fixed = obj.cleaned(["ssrf"], Proof("allow_list", fr.rel, n.line)) if ok else obj.doubt(
                    weak="chỉ so phần đầu của địa chỉ, thiếu dấu / sau tên miền")
                return verdict([fixed])
            if len(text) <= 2 and text.strip("\0") in (".", "..", "/", "\\"):
                return verdict([obj], [obj.doubt(weak="chỉ chặn một vài ký tự đầu")])
            weak = obj.doubt(weak="so phần đầu đường dẫn nhưng thiếu dấu phân cách thư mục")
            return verdict([self.contained(obj, n, fr) if ends else weak])
        if name in ("includes", "has", "indexOf", "contains", "hasOwnProperty", "hasOwn", "in_array", "containsKey") and first is not None:
            box, item = (obj, first) if path != "Object.hasOwn" else (first, args[-1])
            if box is not None and item.taints:
                t, f = self.member_facts(box, item, n, s, fr)
                return Val(cond=(t, f), path=f"{path}()", args=(args, {}), at=(fr.rel, n.line))
            if box is not None and box.taints and item.is_const and isinstance(item.const, str):
                return Val(cond=self.lacks(box, item.const, n, fr), path=f"{path}()", args=(args, {}))
        if name in ("isAuthenticated", "is_authenticated") and obj is not None:
            return Val(cond=(Facts(auth=Proof("auth_guard", fr.rel, n.line)), Facts()), path=f"{path}()")
        return None

    @staticmethod
    def numeric_type(v: Val) -> bool:
        names = [x.path for x in v.items] if v.items is not None else [v.path]
        return bool(names) and all(x in ("int", "float", "bool", "decimal.Decimal", "uuid.UUID") for x in names)

    def contained(self, v: Val, n, fr) -> Val:
        if v.norm:
            return v.cleaned(["path"], Proof("path_containment", fr.rel, n.line))
        return v.doubt(weak="kiểm thư mục gốc trước khi đưa đường dẫn về dạng tuyệt đối, nên dấu .. vẫn lọt qua")

    def member_facts(self, box: Val, item: Val, n, s, fr) -> tuple[Facts, Facts]:
        box = self.contents(box, s)
        t, o = self.flat([box], s)
        if t:
            return Facts(), Facts()
        if o and not (box.path and not box.opaque):
            lax = item.doubt(weak="danh sách cho phép không phải hằng số trong mã")
            return Facts({item.vid: lax}), Facts()
        return Facts(self.allowed(item, Proof("allow_list", fr.rel, n.line))), Facts()

    @staticmethod
    def allowed(item: Val, proof: Proof) -> dict[int, Val]:
        out = {item.vid: item.cleaned((*ALL, "deser"), proof)}
        if re.search(r"(urlparse|urlsplit|URL)\(\)\.(hostname|netloc|host|origin)$", item.path or "") and item.args:
            out |= {v.vid: v.cleaned(["ssrf"], proof) for v in item.args[0] if v.taints}
        return out

    def lacks(self, v: Val, piece: str, n, fr) -> tuple[Facts, Facts]:
        """`if '..' in x: từ chối`: nhánh còn lại không chứa đoạn đó."""
        gone = v.copy(taints=[t.replace(gone=t.gone | {piece}) for t in v.taints])
        merged = frozenset.intersection(*(t.gone for t in gone.taints)) if gone.taints else frozenset()
        rules = rules_without(merged)
        if rules:
            gone = gone.cleaned(rules, Proof("pattern", fr.rel, n.line))
        else:
            gone = gone.doubt(weak=f"chỉ chặn chuỗi {piece!r}, chưa đủ để kết luận")
        return Facts(), Facts({v.vid: gone})

    def replaced(self, path, obj, args, n, s, fr) -> Val:
        if path == "re.sub":
            pattern, new, target = args[0].const, args[1], args[2]
            is_regex = True
        else:
            is_regex = args[0].path in ("%regex", "RegExp()")
            pattern, new, target = args[0].args[0][0].const if is_regex and args[0].args[0] else args[0].const, args[1], obj
        t, o = self.flat([target, new], s)
        v = Val(taints=t, opaque=o, at=(fr.rel, n.line), path=target.path if not t else None)
        if isinstance(target.const, str) and isinstance(pattern, str) and isinstance(new.const, str) and not is_regex:
            v.const = target.const.replace(pattern, new.const)
            return v
        if target.parts and not t:
            v.parts, v.composed = target.parts, target.composed
        if not t or not isinstance(pattern, str):
            return v
        gone = pattern_removes(pattern) if is_regex else frozenset({pattern}) if len(pattern) == 1 else frozenset()
        put = new.const if isinstance(new.const, str) else ""
        gone -= set(put)
        v = v.copy(taints=[x.replace(gone=x.gone | gone) for x in v.taints])
        every = frozenset.intersection(*(x.gone for x in v.taints))
        rules = rules_without(every)
        if rules:
            html = "&" in put or "&" in pattern
            return v.cleaned(rules, Proof("output_escaping" if html and rules == ["xss"] else "pattern", fr.rel, n.line, "replace"))
        if pattern in ("..", "../", "'", '"') or gone & set("'\"<./\\"):
            return v.doubt(weak="tự lọc ký tự bằng replace(), chưa chắc đã đủ") if not set("<>&") & gone else v
        return v

    # ================= so sánh =================
    def compare(self, op, a: Val, b: Val, n, s, fr) -> tuple[Facts, Facts]:
        if op in ("!=", "is not", "not in"):
            yes, no = self.compare({"!=": "==", "is not": "is", "not in": "in"}[op], a, b, n, s, fr)
            return no, yes
        proof = Proof("allow_list", fr.rel, n.line)
        if op == "in":
            if a.is_const and isinstance(a.const, str):
                if fr.lang.identity(f"{b.path or '?'}.{a.const}"):
                    return Facts(auth=Proof("auth_guard", fr.rel, n.line)), Facts()
                if b.taints and not b.keyed:
                    return self.lacks(b, a.const, n, fr)
                return Facts(), Facts()
            if a.taints:
                return self.member_facts(b, a, n, s, fr)
            if (b.path or "").endswith(".parents") or b.taints:
                target = b
                if target.taints and target.norm:
                    return Facts({target.vid: self.contained(target, n, fr)}), Facts()
            return Facts(), Facts()
        if op in ("==", "is"):
            for x, y in ((a, b), (b, a)):
                got = self.equal(x, y, n, s, fr, proof)
                if got is not None:
                    return got
            return Facts(), Facts()
        for x, y in ((a, b), (b, a)):       # arr.indexOf(x) >= 0, arr.indexOf(x) < 0
            if (x.path or "").endswith(".indexOf()") and x.cond and y.is_const:
                return x.cond if op in (">", ">=") else x.cond[::-1]
        return Facts(), Facts()

    def equal(self, x: Val, y: Val, n, s, fr, proof) -> tuple[Facts, Facts] | None:
        if x.owner is not None:
            if y.ident:
                ok = Proof("ownership_check", fr.rel, n.line)
                x.owner.proof = x.owner.proof or ok
                return Facts(owned={x.owner.table: ok}), Facts()
            if not y.is_const:
                x.owner.unsure = "có so sánh cột chủ sở hữu nhưng chưa rõ vế còn lại có phải người đang đăng nhập không"
            return Facts(), Facts()
        if x.ident:
            if y.is_const and y.const in (None, False, 0, ""):
                return Facts(), Facts(auth=Proof("auth_guard", fr.rel, n.line))
            if y.taints:
                return Facts({y.vid: s.see(y).copy(ident=True)}, Proof("auth_guard", fr.rel, n.line)), Facts()
            return Facts(auth=Proof("auth_guard", fr.rel, n.line)), Facts()
        if x.path == "typeof()" and y.is_const and x.args[0]:
            item = x.args[0][0]
            if y.const in ("number", "boolean", "bigint") and item.taints:
                return Facts({item.vid: item.cleaned(ALL, Proof("numeric_cast", fr.rel, n.line))}), Facts()
            return Facts(), Facts()
        if (x.path or "").endswith(".indexOf()") and x.cond and y.const == -1:
            return x.cond[::-1]
        if x.path == "os.path.commonpath()" and x.args[0]:
            box = self.contents(x.args[0][0], s)
            good = {v.vid: self.contained(v, n, fr) for v in box.items or () if v.taints}
            return Facts(good), Facts()
        if x.taints and y.is_const and y.const is not None and not x.path == "%match":
            return Facts(self.allowed(x, proof)), Facts()
        if x.taints and y.taints and x.vid != y.vid:       # basename(x) == x, x == làm_sạch(x)
            mine = {t.src: t for t in x.taints}
            extra = [c for t in y.taints if t.src in mine for c in t.clean if mine[t.src].proof(c[0]) is None]
            if extra:
                out = x
                for rule, p in extra:
                    out = out.cleaned([rule], p)
                return Facts({x.vid: out}), Facts()
        return None

    # ================= điểm nhạy cảm =================
    def check_sinks(self, path, obj, name, args, kwargs, n, s, fr) -> list[str]:
        out = []
        for spec in fr.lang.sinks(path):
            if spec.get("recv"):
                v = obj
            else:
                i = spec["arg"]
                v = args[i] if args and -len(args) <= i < len(args) else None
                for k in spec.get("name", ()):
                    v = v if v is not None else kwargs.get(k)
            if v is None:
                continue
            v = s.see(v)
            for k in spec.get("field", ()):
                got = s.heap.get((v.vid, k)) or (v.fields or {}).get(k)
                if got is not None:
                    v = got
                    break
            when = spec.get("when")
            if when:
                v = getattr(self, "when_" + when)(v, path, obj, name, args, kwargs, n, s, fr)
                if v is None:
                    continue
            elif v.fields is not None and spec.get("field"):
                continue
            out.append(spec["rule"])
            self.sink(spec["rule"], v, n, s, fr, f"{name or tail(path)}()")
        return out

    def is_db(self, path, n) -> bool:
        if _DB_LIB.search(path):
            return True
        obj = n.func.obj if isinstance(n.func, ir.Attr) else None
        while isinstance(obj, ir.Call) and isinstance(obj.func, ir.Attr):
            obj = obj.func.obj
        last = obj.name if isinstance(obj, ir.Attr) else obj.id if isinstance(obj, ir.Name) else ""
        return bool(_DB_NAME.match(last.lstrip("$_")))

    def when_sql(self, v, path, obj, name, args, kwargs, n, s, fr):
        if v.fields is not None:        # pg: client.query({ text, values })
            v = v.fields.get("text") or v.fields.get("sql")
            if v is None:
                return None
        if v.items is not None or v.ref:
            return None
        return v if (v.text is not None and _SQL.match(v.text)) or self.is_db(path, n) else None

    def when_sql_text(self, v, path, obj, name, args, kwargs, n, s, fr):
        return v if v.text is not None and _SQL.match(v.text) else None

    def when_shell(self, v, path, obj, name, args, kwargs, n, s, fr):
        opts = args[-1] if len(args) > 1 and args[-1].fields is not None else None
        shell = kwargs.get("shell") or (opts.fields.get("shell") if opts else None)
        items = self.contents(v, s).items
        if shell is not None and not (shell.is_const and not shell.const):
            if items:
                return items[0] if len(items) == 1 else self.concat(items, s)
            rest = self.contents(args[1], s).items if fr.js and len(args) > 1 else None
            return self.concat([v, *rest], s) if rest else v
        cmd = items if items is not None else [v, *(self.contents(args[1], s).items or ())] if fr.js and len(args) > 1 else None
        if cmd and len(cmd) >= 3 and re.search(r"(^|[\\/])(sh|bash|zsh|cmd|cmd\.exe|powershell|pwsh)$", str(cmd[0].const), re.I):
            if str(cmd[1].const).lower() in ("-c", "/c", "-lc", "-command"):
                return cmd[2]
        return None

    def when_exec(self, v, path, obj, name, args, kwargs, n, s, fr):
        """Runtime.exec, ProcessBuilder, Process.Start không qua shell, trừ khi chính lệnh là một shell."""
        shell = r"(^|[\\/])((ba|z|da)?sh|cmd(\.exe)?|powershell(\.exe)?|pwsh)$"
        if path.endswith("Process.Start") and v.path == "ProcessStartInfo()" and isinstance(v.args, tuple):
            made, named = v.args
            exe = named.get("FileName") or (made[0] if made else None)
            if exe is not None and not exe.is_const:
                return exe
            if exe is not None and not re.search(shell, str(exe.const), re.I) or "Arguments" in named or len(made) == 2:
                return None                     # đối số đã xét ở chỗ tạo ProcessStartInfo, hoặc là danh sách rời không qua shell
        items = self.contents(v, s).items
        cmd = [s.see(i) for i in items] if items is not None else args[:1] if path.startswith("Runtime") else args
        if len(cmd) > 1:
            if re.search(shell, str(cmd[0].const), re.I):
                return self.concat(cmd[1:], s)
            if self.flat(cmd[:1], s)[0]:
                return cmd[0]
            one = items is None and path.endswith(("Process.Start", "ProcessStartInfo")) and len(args) == 2 and self.contents(cmd[1], s).items is None
            return self.when_args(cmd[1], path, obj, name, args, kwargs, n, s, fr) if one else None     # C#: đối số viết trong một chuỗi
        text = v.text
        if text is None or text[:1] == "\0" or _SHELL.match(text):
            return v
        return v.doubt(weak="lệnh không chạy qua shell nên người ngoài chỉ thêm được tham số, chưa rõ chương trình đó có tham số nguy hiểm không")

    def when_args(self, v, path, obj, name, args, kwargs, n, s, fr):
        if v.text is not None and re.match(r"\s*(/c|-c|-command)\b", v.text, re.I):
            return v
        return v.doubt(weak="lệnh không chạy qua shell nên người ngoài chỉ thêm được tham số, chưa rõ chương trình đó có tham số nguy hiểm không")

    def when_taint(self, v, path, obj, name, args, kwargs, n, s, fr):
        return v if v.taints else None

    def when_curl(self, v, path, obj, name, args, kwargs, n, s, fr):
        return v if (args[1].path or "") == "CURLOPT_URL" else None

    def when_http(self, v, path, obj, name, args, kwargs, n, s, fr):
        last = n.func.obj.id if isinstance(n.func.obj, ir.Name) else n.func.obj.name if isinstance(n.func.obj, ir.Attr) else ""
        return v if "HttpClient" in path or re.search(r"http|client", last, re.I) else None

    def when_snakeyaml(self, v, path, obj, name, args, kwargs, n, s, fr):
        made = obj.args[0] if isinstance(obj.args, tuple) else ()
        return None if any("Safe" in (a.path or "") for a in made) else v

    def when_html_type(self, v, path, obj, name, args, kwargs, n, s, fr):
        kind = args[1] if len(args) > 1 else kwargs.get("contentType")
        return v if kind is not None and "html" in str(kind.const if kind.is_const else kind.path) else None

    def when_objects(self, v, path, obj, name, args, kwargs, n, s, fr):
        """unserialize($x, ['allowed_classes' => false]) không tạo đối tượng nên an toàn."""
        opts = (args[1].fields or {}) if len(args) > 1 else {}
        return None if "allowed_classes" in opts and opts["allowed_classes"].const is False else v

    def when_url(self, v, path, obj, name, args, kwargs, n, s, fr):
        """Hàm đọc được cả file lẫn địa chỉ mạng: xét chữ mở đầu, hoặc tên của dữ liệu."""
        if v.text is not None and v.text[:1] != "\0":
            return v if re.match(r"https?://", v.text, re.I) else None
        return v if any(re.search(r"url|uri|link|href", t.src.label, re.I) for t in v.taints) else None

    def when_file(self, v, path, obj, name, args, kwargs, n, s, fr):
        return None if self.when_url(v, path, obj, name, args, kwargs, n, s, fr) is not None or v.const == "php://input" else v

    def concat(self, items, s) -> Val:
        t, o = self.flat(items, s)
        return Val(taints=t, opaque=o, parts=list(items), composed=next((i.at for i in items if not i.is_const and i.at), None))

    def when_html(self, v, path, obj, name, args, kwargs, n, s, fr):
        ctype = kwargs.get("content_type") or kwargs.get("mimetype")
        kind = str(ctype.const) if ctype is not None and ctype.is_const else s.ctype
        if ctype is None and kwargs.get("headers") is not None:
            kind = str(next((x.const for k, x in (kwargs["headers"].fields or {}).items() if k.lower() == "content-type"), kind))
        if kind and "html" not in kind and "svg" not in kind:
            return None
        if v.fields is not None or v.items is not None or v.keyed or not v.taints:
            return None
        return v

    def when_html_text(self, v, path, obj, name, args, kwargs, n, s, fr):
        return v if v.taints and v.ref is None else None

    def when_string(self, v, path, obj, name, args, kwargs, n, s, fr):
        return v if v.ref is None and (v.parts is not None or v.taints) else None

    def when_unsafe_yaml(self, v, path, obj, name, args, kwargs, n, s, fr):
        loader = kwargs.get("Loader") or (args[1] if len(args) > 1 else None)
        return None if loader is not None and re.search(r"Safe|Base", loader.path or "") else v

    def when_jinja(self, v, path, obj, name, args, kwargs, n, s, fr):
        return v if "jinja2" in path or "flask" in path or re.search(r"jinja|env", str(getattr(n.func.obj, "id", "")), re.I) else None

    def when_pathlib(self, v, path, obj, name, args, kwargs, n, s, fr):
        return v if v.path == "pathlib.Path()" else None

    def when_upload(self, v, path, obj, name, args, kwargs, n, s, fr):
        return v if ".files" in path or ".FILES" in path or (obj is not None and any(".files" in t.src.label for t in obj.taints)) else None

    def when_no_root(self, v, path, obj, name, args, kwargs, n, s, fr):
        return None if len(args) > 1 and args[1].fields is not None and "root" in args[1].fields else v

    def sink(self, rule, v: Val, n, s, fr, what, query=None) -> None:
        from .engine import Obs
        v = s.see(v)
        taints, opaque = self.flat([v], s)
        dynamic = catalog.RULES[rule].get("dynamic")
        if query is None and not taints and not (dynamic and (opaque or v.composed)):
            return
        if rule == "ssrf":
            taints = self.fixed_host(v, taints, n, fr)
        if rule == "path":
            taints = tuple(t.replace(weak=t.weak or "khung web không cho dấu / lọt vào phần này của địa chỉ, nhưng mã không tự kiểm tra")
                           if t.src.seg and t.proof("path") is None else t for t in taints)
        self.note(fr, Obs(rule, fr.rel, n.line, self.end_line(fr.rel, n), fr.fn.qual, taints, opaque, v.composed, s.auth, what, query))

    def end_line(self, rel, n) -> int:
        f = self.p.files[rel]
        if f.text.isascii():
            return n.line + f.text.count("\n", n.a, n.b)
        return n.line + self.p.source(rel, n).count("\n")

    def fixed_host(self, v: Val, taints, n, fr):
        """https://api.congty.vn/x/ + dữ liệu: người ngoài không đổi được máy chủ đích."""
        parts = v.parts or []
        if not parts or isinstance(parts[0], Val) and (parts[0].taints or parts[0].text is not None):
            return taints
        fixed = isinstance(parts[0], Val) or re.match(r"[a-z]+://[^/\0]+/", parts[0], re.I) or parts[0].startswith("/") and parts[0][1:2] != "/"
        if not fixed:
            return taints
        p = Proof("fixed_host", fr.rel, n.line)
        return tuple(t.replace(clean=(*t.clean, ("ssrf", p))) if t.proof("ssrf") is None else t for t in taints)


_COMMON = {"get", "set", "save", "find", "add", "run", "send", "close", "open", "read", "write", "update", "delete", "create", "remove",
           "log", "error", "info", "json", "test", "start", "stop", "init", "render", "end", "next", "keys", "values", "items", "all",
           "first", "count", "exec", "execute", "query", "commit", "fetch", "then", "emit", "on", "format", "parse", "toString", "map"}


def catalog_common(name: str) -> bool:
    return name in _COMMON
