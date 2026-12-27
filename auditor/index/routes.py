"""Nhận ra endpoint của Flask, FastAPI, Django, Express, NestJS và lớp bảo vệ đứng trước mỗi endpoint."""
import re
from dataclasses import dataclass, field

from . import ir

HTTP = {"get", "post", "put", "patch", "delete", "head", "options", "all"}
_AUTH = re.compile(
    r"(log|sign)ed?_?in_?required|login|require[sd]?_?(auth|user|role|admin|permission|scope|token|session)|auth(?!or(?!i[sz]))|jwt|passport|"
    r"protect|permission|is_?(logged|admin|staff)|ensure_?(logged|admin)|verify_?(token|user|session)|"
    r"check_?(token|session|role)|current_?(active_?)?user|roles?_?(required|allowed|guard|s\()|admin_?(only|required)|token_?required|"
    r"user_passes_test|PreAuthorize|Secured", re.I)
_OPEN = re.compile(r"AllowAny|AllowAnonymous|permitAll|csrf", re.I)
_ADMIN = re.compile(r"admin|staff|superuser|role|permission(?!s?\.?IsAuth)", re.I)
_BODY_AUTH = re.compile(r"session|current_user|req\.user|authorization|jwt|token|is_authenticated|isAuthenticated|\buser\b", re.I)
_BODY_DENY = re.compile(r"\b(401|403)\b|abort|Unauthorized|Forbidden|redirect\([^)]*login|PermissionDenied", re.I)
_REJECTS = re.compile(r"\bthrow\b|\b40[13]\b|\bnext\(\s*[^)\s]|\.(status|sendStatus|redirect|send|json|end|render)\(|reject|abort", re.I)
_OVERWRITES = re.compile(r"\breq(?:uest)?\.((?:body|query|params)\.\w+)\s*=(?!=)([^;\n]+)")
_STRING = re.compile(r"""'(?:\\.|[^'\\\n])*'|"(?:\\.|[^"\\\n])*\"""")
_EXPRESS = re.compile(r"^(express(\.Router)?|express\.default|koa-router|@koa/router|fastify|polka|restify\.createServer)\(\)")
_FLASK = re.compile(r"^(flask|quart|sanic|bottle)\.(Flask|Quart|Blueprint|Sanic|Bottle)\(\)$|^bottle$")
_FASTAPI = re.compile(r"^(fastapi|starlette\.\w+)\.(FastAPI|APIRouter|Starlette|Router)\(\)$")
_REQ_TYPES = {
    "express.Request": "req:express", "express.Response": "res:express", "django.http.HttpRequest": "req:django",
    "rest_framework.request.Request": "req:django", "fastapi.Request": "req:starlette", "starlette.requests.Request": "req:starlette",
    "next.NextApiRequest": "req:next", "next/server.NextRequest": "req:next", "next.NextApiResponse": "res:express",
}
_NEST = {"Get": "GET", "Post": "POST", "Put": "PUT", "Patch": "PATCH", "Delete": "DELETE", "All": "ANY"}
_DRF = {"list": "GET", "retrieve": "GET", "create": "POST", "update": "PUT", "partial_update": "PATCH", "destroy": "DELETE"}


def _valid(pattern) -> bool:
    try:
        return bool(re.compile(pattern))
    except (re.error, TypeError):
        return False


def _under(path: str, scope) -> bool:
    """Đường path có nằm trong phạm vi của app.use(scope, ...) không. Không đọc được phạm vi thì coi là không."""
    if scope is None:
        return False
    if isinstance(scope, list):
        return any(_under(path, x) for x in scope)
    if isinstance(scope, str):
        if not (scope := scope.rstrip("/")):
            return True
        scope = re.compile("".join("[^/]+" if x[0] == ":" else re.escape(x) for x in re.split(r"(:\w+)", scope) if x) + r"(/|$)")
        return bool(scope.match(path))
    return bool(scope.search(path))

@dataclass(eq=False)
class Route:
    id: int
    method: str
    path: str
    framework: str
    rel: str
    qual: str
    line: int
    router: int = 0         # vid của app hoặc router
    order: int = 0          # thứ tự khai báo, vì middleware chỉ có hiệu lực với route đứng sau
    guards: list = field(default_factory=list)
    args: list = field(default_factory=list)
    kwargs: dict = field(default_factory=dict)
    this: object = None
    closure: dict | None = None
    html: bool = False
    writes: list = field(default_factory=list)
    src: str = ""           # file chứa `line`, khi đường dẫn đăng ký ở file khác với hàm xử lý

    @property
    def auth(self) -> dict | None:
        return next((g for g in self.guards if g["auth"]), None)

    @property
    def admin(self) -> bool:
        return any(g["admin"] for g in self.guards)


class Frameworks:
    def start_frameworks(self) -> None:
        self.routes: list[Route] = []
        self.uses: dict[int, list] = {}         # vid -> [(thứ tự, tiền tố, guard)]
        self.mounts: dict[int, list] = {}       # vid con -> [(vid cha, tiền tố, thứ tự, guards)]
        self.flags: dict = {}
        self.included: set[str] = set()
        self.drf: list = []
        self.order = 0
        self.route_keys: set = set()
        self.pending: list = []                 # lớp Java, C#: xét sau khi mọi file đã đọc xong
        self.groups: list = []                  # Route::group của Laravel đang mở
        self.wide: dict = {}                    # luật đăng nhập chung cho cả ứng dụng
        self.django = any("django" in f.text for f in self.p.code if f.lang == "python")

    def tick(self) -> int:
        self.order += 1
        return self.order

    # ================= giá trị do khung web truyền vào =================
    def remote(self, rel, line, name, seg=False, keyed=False, numeric=False):
        from ..scan.calls import ALL
        from ..scan.values import Proof, Source, Step, Taint, Val
        src = Source("remote", rel, line, name, seg)
        v = Val(taints=[Taint(src, (Step(rel, line, "", "source"),))], keyed=keyed, path=name if keyed else None, at=(rel, line))
        return v.cleaned(ALL, Proof("numeric_cast", rel, line)) if numeric else v

    def typed(self, rel: str, ann: str, name: str):
        """Giá trị đoán theo kiểu khai báo của tham số."""
        from ..scan.values import Val
        words = re.findall(r"[A-Za-z_][\w.]*", ann or "")
        for w in words[:3]:
            if w in ("str", "int", "string", "number", "Optional", "Annotated", "Promise", "Partial", "readonly"):
                continue
            first, *rest = w.split(".")
            v = self.global_(rel, first)
            if v is None:
                continue
            for r in rest:
                v = self.attr(v, r, self.module_state(rel), self._outer_frame(rel), 0)
            if v.ref and v.ref[0] == "c":
                return self.instance(*v.ref[1:])
            if v.path:
                special = _REQ_TYPES.get(v.path)
                return Val(path=special) if special else Val(path=v.path + "()", opaque=f"tham số {name}")
        return None

    def guess_params(self, rel: str, fn: ir.Func) -> list:
        from ..scan.values import Val
        f = self.p.files[rel]
        params = list(fn.params)
        if f.lang == "python" and fn.kind == "method":
            params = params[1:]
        names = [p.name for p in params]
        web = any(n in ("req", "request", "ctx") for n in names) and any(n in ("res", "response", "resp", "reply", "next") for n in names)
        out = []
        for i, p in enumerate(params):
            v = self.typed(rel, p.ann, p.name)
            if v is None and web and f.lang != "python" and p.name in ("req", "request"):
                v = Val(path="req:express")
            if v is None and web and f.lang != "python" and p.name in ("res", "response", "resp"):
                v = Val(path="res:express")
            if v is None and f.lang == "python" and i == 0 and p.name == "request" and self.django:
                v = Val(path="req:django")
            out.append(v or Val(opaque=f"tham số {p.name} của hàm {fn.name}()"))
        return out

    # ================= lớp bảo vệ =================
    def guard(self, v, rel: str, node, text: str | None = None) -> dict:
        """Mô tả một decorator, middleware hoặc dependency và cho biết nó có kiểm đăng nhập không."""
        text = text or self.p.source(rel, node)
        name = " ".join(text.split())[:80]
        where, line, auth = rel, node.line, bool(_AUTH.search(name)) and not _OPEN.search(name)
        known, body = name, ""
        if v is not None and v.ref and v.ref[0] == "f":
            fn = self.p.files[v.ref[1]].module.funcs[v.ref[2]]
            maker = self.p.files[v.ref[1]].module.funcs.get(fn.parent) if fn.parent not in (None, ir.MODULE) else None
            if maker and not (v.ref[1] == rel and maker.line <= node.line <= maker.end_line):   # hàm tạo middleware, không phải hàm bao quanh app.use
                fn = maker
            where, line = v.ref[1], fn.line
            body = "\n".join(self.p.files[where].lines[fn.line - 1:fn.end_line])
            if self.p.files[where].lang != "python":
                if isinstance(node, ir.Lambda):         # viết ngay tại chỗ: không có tên, chữ trong chuỗi không nói lên điều gì
                    known = _STRING.sub("''", body)
                    auth = bool(_AUTH.search(known))
                if "next()" in body and not _REJECTS.search(body):
                    auth = False                        # tên nghe như lớp bảo vệ nhưng luôn cho đi tiếp
            auth = auth or bool(_BODY_AUTH.search(body) and _BODY_DENY.search(body))
        out = {"name": name, "file": where, "line": line, "auth": auth, "admin": auth and bool(_ADMIN.search(known))}
        if auth and body:
            out["sets"] = [f"req:express.{m[1]}" for m in _OVERWRITES.finditer(body) if _BODY_AUTH.search(m[2])]
        return out

    def add_route(self, key, **kw) -> Route | None:
        if key in self.route_keys:
            return None
        self.route_keys.add(key)
        r = Route(id=len(self.routes) + 1, **kw)
        self.routes.append(r)
        return r

    def find_routes(self) -> None:
        """Chạy các hàm khởi tạo ứng dụng (create_app, setupRoutes) vì route có thể được khai báo bên trong."""
        from ..scan.values import State
        hint = re.compile(r"\.(route|register_blueprint|include_router|add_url_rule|use|get|post|put|patch|delete)\(\s*['\"`/\w]")
        for f in self.p.code:
            if not hint.search(f.text) or f.lang in ("java", "csharp", "php"):
                continue
            for fn in list(f.module.funcs.values()):
                if fn.kind == "module" or fn.cls or not any(self.registers(n, f) for n in ir.walk(fn.body) if isinstance(n, ir.Call)):
                    continue
                self.guarded(lambda f=f, fn=fn: self.invoke(f.rel, fn, self.guess_params(f.rel, fn), {}, None, State(), None, None,
                                                            self.closures.get((f.rel, fn.qual))), (f.rel, fn.qual))
        self.backend_routes()
        self.django_routes()
        self.django_debug()
        for r in self.routes:
            self.finish(r)
        self.routes.sort(key=lambda r: (r.rel, r.line))
        for i, r in enumerate(self.routes, 1):
            r.id = i

    @staticmethod
    def registers(n: ir.Call, f) -> bool:
        if not isinstance(n.func, ir.Attr) or not n.args:
            return False
        name, first = n.func.name, n.args[0]
        if name in ("register_blueprint", "include_router", "add_url_rule", "route"):
            return True
        return f.lang != "python" and name in HTTP | {"use"} and len(n.args) > 1 and isinstance(first, ir.Const) and str(
            first.value).startswith("/")

    def finish(self, r: Route) -> None:
        """Ghép tiền tố và middleware của router cha, đúng theo thứ tự khai báo."""
        vid, order, prefix, seen = r.router, r.order, "", set()
        outer = []
        while vid and vid not in seen:
            seen.add(vid)
            here = [g for o, p, g in self.uses.get(vid, ()) if o < order and _under(prefix + r.path, p)]
            outer = here + outer
            up = self.mounts.get(vid)
            if not up:
                break
            vid, more, order, guards = up[0]
            prefix = more.rstrip("/") + prefix
            outer = list(guards) + outer
        r.path = re.sub(r"/{2,}", "/", (prefix + "/" + r.path.lstrip("/")) if prefix else r.path or "/") or "/"
        r.guards = list({(g["name"], g["file"], g["line"]): g for g in outer + r.guards}.values())

    def run_route(self, r: Route) -> None:
        from ..scan.values import State
        self.reached.add((r.rel, r.qual))
        fn = self.p.files[r.rel].module.funcs[r.qual]
        kwargs = dict(r.kwargs)
        if r.framework == "FastAPI":
            kwargs = self.fastapi_params(r, fn)
        self.trusted = tuple(sorted({x for g in r.guards for x in g.get("sets", ())}))
        try:
            self.invoke(r.rel, fn, r.args, kwargs, None, State(), None, r.this, r.closure)
        finally:
            self.trusted = ()

    def on_return(self, v, n, s, fr) -> None:
        r = self.route
        if r is None or not r.html or fr.depth or fr.fn.qual != r.qual or v.fields is not None:
            return
        kwargs = {}
        if v.items:
            if len(v.items) > 1 and v.items[-1].fields is not None:
                kwargs["headers"] = v.items[-1]
            v = s.see(v.items[0])
        if v.path and re.search(r"(Response|make_response|HttpResponse|jsonify|redirect|render_template\w*|send_file)\(\)", v.path):
            return
        v = self.when_html(v, "", None, "return", [], kwargs, n, s, fr)
        if v is not None:
            self.sink("xss", v, n, s, fr, "return")

    # ================= Flask, FastAPI, NestJS: decorator =================
    def on_function(self, qual: str, v, s, fr) -> None:
        fn = self.p.files[fr.rel].module.funcs[qual]
        if not fn.decorators:
            return
        found, guards = [], []
        for d in fn.decorators:
            call = d if isinstance(d, ir.Call) else None
            target = call.func if call else d
            if isinstance(target, ir.Attr):
                obj = self.x(target.obj, s, fr)
                if target.name in ("before_request", "before_app_request", "middleware"):
                    self.uses.setdefault(obj.vid, []).append((0, "", self.guard(v, fr.rel, d, f"{target.name}: {fn.name}")))
                    continue
                kind = self.framework_of(obj, target.name, fr.rel)
                if kind and call and call.args or kind and target.name == "route":
                    found.append((kind, obj, target.name, call))
                    continue
            guards.append(self.guard(self.x(target, s, fr), fr.rel, d))
        for kind, obj, name, call in found:
            self.python_route(kind, obj, name, call, fn, v, guards, s, fr)
        if self.django and any("permission_classes" in g["name"] or "login_required" in g["name"] for g in guards):
            fn_key = (fr.rel, qual)
            self.closures.setdefault(("guards", *fn_key), guards)
        elif guards:
            self.closures.setdefault(("guards", fr.rel, qual), guards)

    def framework_of(self, obj, name: str, rel: str) -> str | None:
        path = obj.path or ""
        if name != "route" and name not in HTTP | {"api_route", "websocket"}:
            return None
        if _FLASK.match(path):
            return "Flask"
        if _FASTAPI.match(path):
            return "FastAPI"
        if obj.path is None and obj.ref is None:
            return "Flask" if name == "route" else "FastAPI" if "fastapi" in self.p.files[rel].text else None
        return None

    @staticmethod
    def ctor(obj) -> dict:
        return obj.args[1] if isinstance(obj.args, tuple) else {}

    def text_of(self, v) -> str:
        return v.const if v is not None and isinstance(v.const, str) else ""

    def python_route(self, kind, obj, name, call, fn, v, guards, s, fr) -> None:
        args = [self.x(a, s, fr) for a in call.args]
        kw = {k: self.x(a, s, fr) for k, a in call.kwargs.items()}
        path = self.text_of(args[0] if args else kw.get("path") or kw.get("rule"))
        methods = [str(m.const) for m in (kw["methods"].items or ())] if kw.get("methods") is not None else []
        method = ",".join(methods) or ("GET" if name in ("route", "api_route") else name.upper())
        guards = list(guards) + self.depends(kw.get("dependencies"), fr.rel, call)
        prefix = self.text_of(self.ctor(obj).get("url_prefix") or self.ctor(obj).get("prefix"))
        for g in self.depends(self.ctor(obj).get("dependencies"), fr.rel, call):
            guards.insert(0, g)
        html = kind == "Flask" or (kw.get("response_class") is not None and "HTML" in (kw["response_class"].path or ""))
        self.add_route((fr.rel, fn.qual, method, path), method=method, path=prefix + path, framework=kind, rel=fr.rel, qual=fn.qual,
                       line=fn.line, router=obj.vid, order=self.tick(), guards=guards, html=html,
                       kwargs=self.flask_params(path, fr.rel, call.line) if kind == "Flask" else {})

    def flask_params(self, path: str, rel: str, line: int) -> dict:
        out = {}
        for conv, name in re.findall(r"<(?:(\w+)(?:\([^)]*\))?:)?(\w+)>", path):
            out[name] = self.remote(rel, line, f"{name} trong địa chỉ", seg=conv not in ("path",), numeric=conv in ("int", "float", "uuid"))
        return out

    def depends(self, v, rel, node) -> list[dict]:
        out = []
        for x in (v.items or ()) if v is not None else ():
            dep = x.args[0][0] if isinstance(x.args, tuple) and x.args[0] else None
            if dep is not None:
                name = self.p.files[dep.ref[1]].module.funcs[dep.ref[2]].name if dep.ref and dep.ref[0] == "f" else dep.path or "Depends"
                out.append(self.guard(dep, rel, node, f"Depends({name})"))
        return out

    def fastapi_params(self, r: Route, fn: ir.Func) -> dict:
        from ..scan.values import State, Val
        out = {}
        s, outer = State(), self._outer_frame(r.rel)
        params = fn.params[1:] if fn.kind == "method" else fn.params
        for p in params:
            d = self.x(p.default, self.module_state(r.rel), outer) if p.default is not None else None
            node = p.default
            if p.ann_expr is not None:
                for n in ir.walk(p.ann_expr):
                    if isinstance(n, ir.Call) and "Depends" in self.p.source(r.rel, n)[:12]:
                        d, node = self.x(n, self.module_state(r.rel), outer), n
            path = d.path or "" if d is not None else ""
            if path.endswith(("Depends()", "Security()")):
                dep = d.args[0][0] if d.args and d.args[0] else self.typed(r.rel, p.ann, p.name)
                g = self.guard(dep, r.rel, node)
                r.guards.append(g)
                got = Val(opaque=p.name)
                if dep is not None and dep.ref and dep.ref[0] == "f":
                    dfn = self.p.files[dep.ref[1]].module.funcs[dep.ref[2]]
                    got = self.invoke(dep.ref[1], dfn, [], self.fastapi_params(Route(0, "", r.path, "FastAPI", dep.ref[1], dfn.qual, 0), dfn),
                                      None, s, outer, None, None)
                    s.dead_end = False
                out[p.name] = Val(ident=True, path=f"identity.{p.name}") if g["auth"] and not got.taints else got
                continue
            word = re.sub(r"\s*\|\s*None|Optional\[|Annotated\[|\]", "", p.ann).split(",")[0].strip()
            if word in ("int", "float", "bool", "UUID", "uuid.UUID", "Decimal", "date", "datetime"):
                out[p.name] = self.remote(r.rel, fn.line, p.name, numeric=True)
            elif word in ("", "str", "EmailStr", "list[str]", "List[str]", "bytes", "dict", "Any"):
                out[p.name] = self.remote(r.rel, fn.line, p.name, seg=f"{{{p.name}}}" in r.path, keyed=word == "dict")
            else:
                got = self.typed(r.rel, p.ann, p.name)
                if got is not None and got.path and not got.ref:
                    out[p.name] = got
                else:                                   # model pydantic: mọi trường đều do khách gửi
                    out[p.name] = self.remote(r.rel, fn.line, p.name, keyed=True)
        return out

    def on_class(self, rel: str, cls: str, v, s, fr) -> None:
        if fr.bare:
            self.pending.append((rel, cls))
            return
        c = self.p.files[rel].module.classes[cls]
        funcs = self.p.files[rel].module.funcs
        for qual in c.methods.values():
            if funcs[qual].decorators:
                self.on_nest_method(rel, cls, funcs[qual], s, fr)

    def deco(self, node):
        """Tên và đối số của một decorator."""
        call = node if isinstance(node, ir.Call) else None
        f = call.func if call else node
        return (f.id if isinstance(f, ir.Name) else f.name if isinstance(f, ir.Attr) else ""), (call.args if call else [])

    def on_nest_method(self, rel, cls, fn, s, fr) -> None:
        c = self.p.files[rel].module.classes[cls]
        base = next((a for d in c.decorators for name, a in [self.deco(d)] if name == "Controller"), None)
        if base is None:
            return
        prefix = str(base[0].value) if base and isinstance(base[0], ir.Const) else ""
        guards = [self.guard(None, rel, d) for d in (*c.decorators, *fn.decorators) if self.deco(d)[0] in ("UseGuards", "Roles", "Auth")]
        args = []
        for p in fn.params:
            args.append(self.nest_param(rel, fn, p))
        for d in fn.decorators:
            name, a = self.deco(d)
            if name in _NEST:
                path = "/" + "/".join(x.strip("/") for x in (prefix, str(a[0].value) if a and isinstance(a[0], ir.Const) else "") if x)
                self.add_route((rel, fn.qual, name, path), method=_NEST[name], path=path, framework="NestJS", rel=rel, qual=fn.qual,
                               line=fn.line, order=self.tick(), guards=list(guards), args=args, html=True, this=self.instance(rel, cls))

    def nest_param(self, rel, fn, p):
        from ..scan.values import Val
        for d in p.decorators:
            name, a = self.deco(d)
            key = str(a[0].value) if a and isinstance(a[0], ir.Const) else ""
            text = self.p.source(rel, d)
            if name in ("Param", "Query", "Body", "Headers", "UploadedFile", "Cookies"):
                return self.remote(rel, d.line, f"@{name}({key})" if key else f"@{name}()", keyed=not key,
                                   numeric="ParseInt" in text or "ParseUUID" in text or "ParseFloat" in text)
            if name in ("Req", "Request"):
                return Val(path="req:express")
            if name in ("Res", "Response"):
                return Val(path="res:express")
            if re.search(r"user|auth|account", name, re.I):
                return Val(ident=True, path=f"identity.{name}")
        return self.typed(rel, p.ann, p.name) or Val(opaque=f"tham số {p.name}")

    # ================= Express, Django, hàm đăng ký =================
    def on_call(self, path, obj, name, args, kwargs, n, s, fr):
        from ..scan.values import Val
        self.config_call(path, obj, name, args, kwargs, n, s, fr)
        if fr.bare or fr.php:
            return self.backend_call(path, obj, name, args, n, s, fr)
        if name == "bind" and obj is not None and obj.ref and obj.ref[0] == "f":
            return obj
        if name == "as_view" and obj is not None and obj.ref and obj.ref[0] == "c":
            return Val(args={"view": obj.ref})
        if path in ("django.urls.path", "django.urls.re_path", "django.conf.urls.url") and len(args) > 1:
            return Val(args={"django": (self.text_of(args[0]), args[1], fr.rel, n.line)})
        if path in ("django.urls.include", "django.conf.urls.include") and args:
            return Val(args={"include": args[0]})
        if obj is None:
            return None
        if name in ("register_blueprint", "include_router") and args:
            guards = self.depends(kwargs.get("dependencies"), fr.rel, n)
            self.mounts.setdefault(args[0].vid, []).append(
                (obj.vid, self.text_of(kwargs.get("url_prefix") or kwargs.get("prefix")), self.tick(), guards))
            return Val(const=None)
        if name == "register" and (obj.path or "").startswith("rest_framework.routers") and len(args) > 1 and args[1].ref:
            self.drf.append((self.text_of(args[0]), args[1].ref, fr.rel, n.line))
            return Val(const=None)
        if name == "add_url_rule" and args:
            return self.url_rule(obj, args, kwargs, n, s, fr)
        base = obj.path or ""
        if base.startswith("res:express"):
            if name in ("type", "contentType") and args:
                s.ctype = self.text_of(args[0])
            elif name in ("set", "setHeader", "header") and len(args) > 1 and self.text_of(args[0]).lower() == "content-type":
                s.ctype = self.text_of(args[1])
            elif name == "writeHead" and args and args[-1].fields:
                s.ctype = next((self.text_of(v) for k, v in args[-1].fields.items() if k.lower() == "content-type"), s.ctype)
            return None
        if fr.js and (_EXPRESS.match(base) or obj.ref is None and self.named_app(n)):
            return self.express(obj, name, args, n, s, fr)
        return None

    @staticmethod
    def named_app(n) -> bool:
        o = n.func.obj
        while isinstance(o, ir.Call) and isinstance(o.func, ir.Attr):
            o = o.func.obj
        last = o.id if isinstance(o, ir.Name) else o.name if isinstance(o, ir.Attr) else ""
        return bool(re.search(r"(^|_)(app|router|server|routes?)$|Router$", last, re.I))

    def url_rule(self, obj, args, kwargs, n, s, fr):
        from ..scan.values import Val
        view = kwargs.get("view_func") or (args[2] if len(args) > 2 else None)
        path = self.text_of(args[0])
        if view is not None and view.ref and view.ref[0] == "f":
            methods = [str(m.const) for m in (kwargs["methods"].items or ())] if kwargs.get("methods") is not None else ["GET"]
            _, rel, qual = view.ref
            self.add_route((rel, qual, path), method=",".join(methods), path=path, framework="Flask", rel=rel, qual=qual, line=n.line, src=fr.rel,
                           router=obj.vid, order=self.tick(), html=True, guards=list(self.closures.get(("guards", rel, qual), ())),
                           kwargs=self.flask_params(path, fr.rel, n.line))
        elif view is not None and isinstance(view.args, dict) and "view" in view.args:
            self.class_view(view.args["view"], path, "Flask", self.flask_params(path, fr.rel, n.line), obj.vid)
        return Val(const=None)

    def class_view(self, ref, path, framework, kwargs, router=0) -> None:
        from ..scan.values import Val
        _, rel, cls = ref
        this = self.instance(rel, cls)
        if framework == "Django":
            this.fields["request"] = Val(path="req:django")
            from ..scan.values import NOTHING
            this.fields["kwargs"] = Val(fields=dict(kwargs)) if kwargs else NOTHING
        guards = []
        for r, c in self.lineage(rel, cls):
            k = self.p.files[r].module.classes[c]
            guards += [self.guard(None, r, d) for d in k.decorators]
            if "permission_classes" in k.attrs:
                guards.append(self.guard(None, r, k.attrs["permission_classes"]))
        guards += [{"name": b, "file": rel, "line": 1, "auth": True, "admin": "Permission" in b or "Staff" in b}
                   for b in self.outer_bases(rel, cls) if re.search(r"LoginRequired|PermissionRequired|UserPassesTest", b)]
        for name, method in {**{h: h.upper() for h in HTTP}, **_DRF}.items():
            hit = self.find_method(rel, cls, name)
            if not hit:
                continue
            fn = self.p.files[hit[0]].module.funcs[hit[1]]
            args = [Val(path="req:django")] if framework == "Django" else []
            own = list(self.closures.get(("guards", *hit), ())) or [self.guard(None, hit[0], d) for d in fn.decorators]
            names = {p.name for p in fn.params}
            kw = {k: v for k, v in kwargs.items() if k in names}
            if name in _DRF and "pk" in names:
                kw.setdefault("pk", self.remote(hit[0], fn.line, "pk trong địa chỉ", seg=True))
            self.add_route((*hit, path, name), method=method, path=path, framework=framework, rel=hit[0], qual=hit[1], line=fn.line,
                           router=router, order=self.tick(), guards=guards + own, args=args, kwargs=kw, this=this, html=framework == "Flask")

    # ---- Django ----
    def django_routes(self) -> None:
        if not self.django:
            return
        lists = {}
        for f in self.p.code:
            if f.lang == "python" and "urlpatterns" in f.text:
                s = self.module_state(f.rel)
                v = s.vars.get("urlpatterns")
                if v is not None:
                    lists[f.rel] = self.contents(v, s).items or []
        nested = {self.include_target(rel, x) for rel, items in lists.items() for x in items}
        for rel, items in lists.items():
            if rel not in nested:
                self.django_list(rel, items, "/", lists, 0)
        for prefix, ref, rel, line in self.drf:
            self.class_view(ref, f"/{prefix}/", "Django", {})

    def include_target(self, rel, item) -> str | None:
        view = item.args["django"][1] if isinstance(item.args, dict) and "django" in item.args else None
        inc = view.args.get("include") if view is not None and isinstance(view.args, dict) else None
        if inc is None:
            return None
        if inc.ref and inc.ref[0] == "m":
            return inc.ref[1]
        if inc.items:
            inc = inc.items[0]
        return self.p.resolve(rel, inc.const) if isinstance(inc.const, str) else None

    def django_list(self, rel, items, prefix, lists, depth) -> None:
        for item in items:
            if not isinstance(item.args, dict) or "django" not in item.args:
                continue
            path, view, where, line = item.args["django"]
            path = prefix + path.lstrip("^").rstrip("$")
            target = self.include_target(rel, item)
            if target:
                if depth < 5:
                    self.django_list(target, lists.get(target, []), path, lists, depth + 1)
                continue
            kwargs = self.flask_params(path, where, line)
            for name in re.findall(r"\(\?P<(\w+)>", path):
                kwargs[name] = self.remote(where, line, f"{name} trong địa chỉ")
            if view.ref and view.ref[0] == "f":
                from ..scan.values import Val
                _, vrel, qual = view.ref
                fn = self.p.files[vrel].module.funcs[qual]
                self.add_route((vrel, qual, path), method="ANY", path=path, framework="Django", rel=vrel, qual=qual, line=fn.line,
                               order=self.tick(), args=[Val(path="req:django")], guards=list(self.closures.get(("guards", vrel, qual), ())),
                               kwargs={k: v for k, v in kwargs.items() if k in {p.name for p in fn.params}})
            elif isinstance(view.args, dict) and "view" in view.args:
                self.class_view(view.args["view"], path, "Django", kwargs)

    # ---- Express ----
    def express(self, obj, name, args, n, s, fr):
        from ..scan.values import Val
        if name == "route" and args:
            v = Val(path=(obj.path or "express.Router()") + ".route()", args=(args, {}))
            v.elem = obj
            return v
        chained = obj.path and obj.path.endswith(".route()") and obj.elem is not None
        if name == "use":
            first = args[0] if args else None
            prefix = self.text_of(first)
            scope = prefix
            if first is not None and first.path == "%regex":
                scope = re.compile(first.args[0][0].const) if _valid(first.args[0][0].const) else None
            elif first is not None and first.items and all(isinstance(x.const, str) for x in first.items):
                prefix, scope = first.items[0].const, [x.const for x in first.items]
            guards = []
            for a, node in zip(args, n.args):
                if a.path and _EXPRESS.match(a.path):
                    self.mounts.setdefault(a.vid, []).append((obj.vid, prefix, self.tick(), list(guards)))
                elif not a.is_const and (a is not first or scope == ""):
                    g = self.guard(a, fr.rel, node)
                    guards.append(g)
                    self.uses.setdefault(obj.vid, []).append((self.tick(), scope, g))
            return Val(const=None)
        if name not in HTTP or not args:
            return None
        router, path, handlers, nodes = obj, self.text_of(args[0]), args[1:], n.args[1:]
        if chained:
            router, path, handlers, nodes = obj.elem, self.text_of(obj.args[0][0]), args, n.args
        elif not isinstance(args[0].const, str) and args[0].path != "%regex" and args[0].items is None:
            return None
        flat, flat_nodes = [], []
        for h, node in zip(handlers, nodes):
            for x in h.items or [h]:
                flat.append(x)
                flat_nodes.append(node)
        found = None
        for i in range(len(flat) - 1, -1, -1):
            found = self.handler(flat[i])
            if found is not None:
                break
        if found is None:
            return obj if chained else None
        _, rel, qual = found.ref
        fn = self.p.files[rel].module.funcs[qual]
        req, res, nxt = Val(path="req:express"), Val(path="res:express"), Val(path="next")
        self.add_route((fr.rel, n.line, name, path, qual), method="ANY" if name == "all" else name.upper(), path=path or "/",
                       framework="Express", rel=rel, qual=qual, line=n.line, src=fr.rel, router=router.vid, order=self.tick(),
                       guards=[self.guard(x, fr.rel, node) for x, node in zip(flat[:i], flat_nodes)],
                       args=[Val(opaque="lỗi"), req, res, nxt] if len(fn.params) == 4 else [req, res, nxt],
                       this=(found.args or {}).get("this"), closure=(found.args or {}).get("closure"))
        return obj if chained else Val(const=None)

    def handler(self, v):
        """Hàm xử lý thật, kể cả khi được bọc trong asyncHandler(...)."""
        if v.ref and v.ref[0] == "f":
            return v
        for a in (v.args[0] if isinstance(v.args, tuple) else ()):
            got = self.handler(a)
            if got is not None:
                return got
        return None

    def on_assign_attr(self, obj, name, v, n, s, fr) -> None:
        self.config_assign(obj, name, v, n, fr)
