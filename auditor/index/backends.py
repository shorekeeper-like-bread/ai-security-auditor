"""Endpoint của Spring, Servlet, ASP.NET Core, Laravel và PHP thuần, kèm lớp bảo vệ đứng trước."""
import re

from . import ir
from .lang.typed import NUMERIC
from .routes import _ADMIN, _AUTH, _BODY_AUTH, HTTP

_SPRING = {"GetMapping": "GET", "PostMapping": "POST", "PutMapping": "PUT", "PatchMapping": "PATCH", "DeleteMapping": "DELETE",
           "RequestMapping": "ANY"}
_ASPNET = {"HttpGet": "GET", "HttpPost": "POST", "HttpPut": "PUT", "HttpPatch": "PATCH", "HttpDelete": "DELETE"}
_SERVLET = {"doGet": "GET", "doPost": "POST", "doPut": "PUT", "doDelete": "DELETE", "service": "ANY"}
_RESOURCE = {"index": ("GET", ""), "store": ("POST", ""), "show": ("GET", "/{id}"), "update": ("PUT", "/{id}"), "destroy": ("DELETE", "/{id}")}
_PERSON = {"Principal", "Authentication", "Jwt", "UserDetails", "OAuth2User", "OidcUser", "ClaimsPrincipal"}
_WEB_TYPES = {"HttpServletRequest": "req:servlet", "HttpServletResponse": "res:servlet", "HttpSession": "req:servlet.getSession()",
              "WebRequest": "req:servlet", "HttpRequest": "req:aspnet.Request", "HttpContext": "req:aspnet.HttpContext",
              "HttpResponse": "req:aspnet.Response"}
_MARKS = {"RequestParam", "PathVariable", "RequestHeader", "RequestBody", "ModelAttribute", "CookieValue", "RequestPart", "FromQuery",
          "FromRoute", "FromBody", "FromForm", "FromHeader"}
_TEXT = {"String", "string", "object", "Object", "CharSequence", "Optional", "List", "IEnumerable", "Set", ""}
_TABLES = {"Map", "MultiValueMap", "JsonNode", "MultipartFile", "IFormFile", "IFormCollection", "IFormFileCollection", "Dictionary", "JObject",
           "JsonElement", "HttpEntity", "IQueryCollection"}
_INNER = re.compile(r"(Service|Repository|Context|Handler|Factory|Logger|Manager|Client|Provider|Mapper|Validator|Store|Options)$")
_STRICT = re.compile(r"anyRequest\(\)\s*\.\s*(authenticated|fullyAuthenticated|has(Any)?(Role|Authority))|anyExchange\(\)\s*\.\s*authenticated")
_PERMIT = re.compile(r"(?:requestMatchers|antMatchers|mvcMatchers|pathMatchers)\(((?:[^()]|\([^()]*\))*)\)\s*\.\s*(?:permitAll|anonymous)")


def words(kind: str) -> tuple[str, str]:
    """Tên ngắn của kiểu và kiểu bên trong: Optional<String> thành (Optional, String)."""
    m = re.match(r"(?:final\s+)?\??(?:[\w\\]+[.\\])*(\w*)\s*(?:<\s*(?:\w+\.)*(\w+))?", kind or "")
    return (m.group(1), m.group(2) or "") if m else ("", "")


def join_path(*parts: str) -> str:
    return "/" + "/".join(p.strip("/") for p in parts if p and p.strip("/"))


class Backends:
    # ================= kiểu khai báo =================
    def typed(self, rel: str, ann: str, name: str):
        from ..scan.values import Val
        from .project import NAMESPACED
        if self.p.files[rel].lang not in NAMESPACED:
            return super().typed(rel, ann, name)
        kind, inner = words(ann)
        what = f"tham số {name}" if name else f"trường kiểu {kind}"
        if kind == "DbSet":
            from .tables import singular
            table = self.p.tables.get(singular(inner))
            return Val(args={"table": table}, opaque=inner) if table else None
        if not kind or kind in NUMERIC or kind in ("String", "string", "var", "void", "array", "mixed", "object", "Object"):
            return None
        if kind in _WEB_TYPES:
            return Val(path=_WEB_TYPES[kind])
        if kind in _PERSON:
            return Val(ident=True, path=f"identity.{kind}")
        cls = self.class_of(rel, kind)
        if cls is None:
            v = self.global_(rel, kind)
            path = v.path if v is not None and v.path else kind
            return Val(path="req:laravel") if path == "Request" else Val(path=path + "()", opaque=what)
        crel, qual = cls
        c = self.p.files[crel].module.classes[qual]
        if "%interface" in c.bases and not any("Repository" in b for b in c.bases):
            made = self.impls.get(kind, [])
            return self.instance(*made[0]) if len(made) == 1 else Val(opaque=what)
        if self.p.files[rel].lang == "php" and any(b.endswith("Request") for b in self.outer_bases(crel, qual)):
            return Val(path="req:laravel")
        return self.instance(crel, qual)

    def class_of(self, rel: str, name: str):
        v = self.global_(rel, name)
        return v.ref[1:] if v is not None and v.ref and v.ref[0] == "c" else None

    # ================= tham số do khung web truyền vào =================
    def marks_of(self, decorators) -> dict:
        return {self.deco(d)[0]: d for d in decorators}

    def web_param(self, rel: str, fn, p, path: str, minimal=False):
        """Giá trị của một tham số trong hàm xử lý của Spring hoặc ASP.NET Core."""
        from ..scan.values import Val
        marks, (kind, inner) = self.marks_of(p.decorators), words(p.ann)
        if kind in _PERSON or marks.keys() & {"AuthenticationPrincipal", "CurrentUser"}:
            return Val(ident=True, path=f"identity.{p.name}")
        if kind in _WEB_TYPES or marks.keys() & {"FromServices", "Value", "Autowired", "SessionAttribute", "RequestAttribute"}:
            return self.typed(rel, p.ann, p.name) or Val(opaque=f"tham số {p.name}")
        mark = next(iter(marks.keys() & _MARKS), "")
        java = self.p.files[rel].lang == "java"
        name = f"@{mark} {p.name}" if mark and java else f"[{mark}] {p.name}" if mark else f"tham số {p.name}"
        seg = "{" + p.name in path or mark in ("PathVariable", "FromRoute")
        real = inner if kind in ("Optional", "List", "Set", "IEnumerable") and inner else kind
        if real in NUMERIC:
            return self.remote(rel, fn.line, name, numeric=True)
        if kind in _TABLES:
            return self.remote(rel, fn.line, name, keyed=True)
        cls = self.class_of(rel, real) if real not in _TEXT else None
        if cls is None:
            return self.remote(rel, fn.line, name, seg=seg) if real in _TEXT or mark else self.typed(rel, p.ann, p.name)
        bases = self.p.files[cls[0]].module.classes[cls[1]].bases
        if "%enum" in bases:
            return self.remote(rel, fn.line, name, numeric=True)
        if "%interface" in bases or not mark and minimal and (_INNER.search(real) or any("Context" in b for b in bases)):
            return self.typed(rel, p.ann, p.name)
        return self.dto(cls, rel, fn.line, name, 0)

    def dto(self, cls, rel, line, name, depth):
        """Đối tượng khách gửi: mỗi trường là một nguồn riêng, trường kiểu số thì vô hại."""
        fields = {}
        for r, c in self.lineage(*cls):
            for attr, node in self.p.files[r].module.classes[c].attrs.items():
                kind = node.args[0].value if isinstance(node, ir.Call) and getattr(node.func, "id", "") == "%typed" else ""
                word, _ = words(kind)
                sub = self.class_of(r, word) if word and word not in _TEXT | NUMERIC and depth < 2 else None
                enum = sub and "%enum" in self.p.files[sub[0]].module.classes[sub[1]].bases
                fields.setdefault(attr, self.dto(sub, rel, line, f"{name}.{attr}", depth + 1) if sub and not enum else self.remote(
                    rel, line, f"{name}.{attr}", numeric=word in NUMERIC or bool(enum)))
        v = self.remote(rel, line, name, keyed=True)
        v.fields = fields
        return v

    # ================= tìm endpoint =================
    def backend_routes(self) -> None:
        for rel, cls in self.pending:
            java = self.p.files[rel].lang == "java"
            self.guarded(lambda: (self.spring_class if java else self.aspnet_class)(rel, cls), (rel, cls))
        for f in self.p.code:
            if f.lang == "csharp" and re.search(r"\.Map(Get|Post|Put|Patch|Delete)\(", f.text):
                self.minimal_api(f)
            elif f.lang == "php":
                self.plain_php(f)

    def class_methods(self, rel, cls) -> list:
        return [fn for fn in self.p.files[rel].module.funcs.values() if fn.cls == cls and fn.name != "constructor"]

    def paths(self, node) -> list[str]:
        """Các địa chỉ ghi trong @GetMapping({"/a", "/b"}) hay [HttpGet("{id}")]."""
        if not isinstance(node, ir.Call):
            return [""]
        got = [*node.args[:1], *(node.kwargs[k] for k in ("value", "path", "urlPatterns") if k in node.kwargs)]
        items = [x for g in got for x in (g.items if isinstance(g, ir.Seq) else [g])]
        return [str(x.value) for x in items if isinstance(x, ir.Const)] or [""]

    def own_guards(self, rel, *decorators) -> list[dict]:
        return [self.guard(None, rel, d, " ".join(self.p.source(rel, d).split())) for d in decorators if _AUTH.search(self.deco(d)[0])
                and self.deco(d)[0] not in _SPRING]

    def head(self, rel, fn) -> str:
        """Phần khai báo của hàm: từ khóa truy cập và kiểu trả về."""
        return re.split(rf"\b{re.escape(fn.name)}\s*\(", self.p.source(rel, fn), maxsplit=1)[0]

    def global_guard(self, lang: str):
        """Luật chung cho mọi endpoint: SecurityFilterChain của Spring, RequireAuthorization của ASP.NET Core."""
        if lang not in self.wide:
            self.wide[lang] = None
            for f in self.p.code:
                m = f.lang == lang and (_STRICT if lang == "java" else re.compile(
                    r"MapControllers\(\)\s*\.\s*RequireAuthorization|FallbackPolicy\s*=|new AuthorizeFilter")).search(f.text)
                if m:
                    opened = [re.compile(re.sub(r"\\\*\\\*|\\\{[^}]*\\\}|\\\*", ".*", re.escape(p)) + "$") for box in _PERMIT.findall(f.text)
                              for p in re.findall(r'"([^"]+)"', box)]
                    line = f.text.count("\n", 0, m.start()) + 1
                    self.wide[lang] = {"name": " ".join(m.group().split()), "file": f.rel, "line": line, "auth": True,
                                       "admin": bool(re.search("Role", m.group()))}, opened
                    break
        return self.wide[lang]

    def spring_class(self, rel, cls) -> None:
        c = self.p.files[rel].module.classes[cls]
        marks = self.marks_of(c.decorators)
        if any(b.endswith("HttpServlet") for b in self.outer_bases(rel, cls)):
            for fn in self.class_methods(rel, cls):
                if fn.name in _SERVLET:
                    for path in self.paths(marks.get("WebServlet")):
                        self.add_route((rel, fn.qual, path), method=_SERVLET[fn.name], path=path or f"/{c.name}", framework="Servlet", rel=rel,
                                       qual=fn.qual, line=fn.line, order=self.tick(), args=self.guess_params(rel, fn), this=self.instance(rel, cls))
            return
        if not marks.keys() & {"RestController", "Controller"}:
            return
        prefix, rest = self.paths(marks.get("RequestMapping"))[0], "RestController" in marks or "ResponseBody" in marks
        for fn in self.class_methods(rel, cls):
            own = self.marks_of(fn.decorators)
            hit = next((m for m in own if m in _SPRING), None)
            if not hit:
                continue
            verbs = re.findall(r"\b(GET|POST|PUT|PATCH|DELETE)\b", self.p.source(rel, own[hit])) if hit == "RequestMapping" else []
            head = self.head(rel, fn)
            kinds = head if "produces" in head or "RequestMapping" not in marks else self.p.source(rel, marks["RequestMapping"])
            html = (rest or "ResponseBody" in own) and bool(re.search(r"(\bString|<String>)\s*$", head)) and (
                "produces" not in kinds or bool(re.search(r"text/html|TEXT_HTML", kinds)))
            for part in self.paths(own[hit]):
                path = join_path(prefix, part)
                guards = self.own_guards(rel, *c.decorators, *fn.decorators)
                wide = self.global_guard("java")
                if wide and not any(p.match(path) for p in wide[1]):
                    guards.insert(0, wide[0])
                self.add_route((rel, fn.qual, path), method=",".join(verbs) or _SPRING[hit], path=path, framework="Spring", rel=rel,
                               qual=fn.qual, line=fn.line, order=self.tick(), guards=guards, html=html, this=self.instance(rel, cls),
                               args=[self.web_param(rel, fn, p, path) for p in fn.params])

    def aspnet_class(self, rel, cls) -> None:
        c = self.p.files[rel].module.classes[cls]
        outer = self.outer_bases(rel, cls)
        page = any(b == "PageModel" for b in outer)
        if not page and not c.name.endswith("Controller") and not any(b.startswith("Controller") for b in outer):
            return
        marks, short = self.marks_of(c.decorators), c.name.removesuffix("Controller").removesuffix("Model")
        prefix = self.paths(marks.get("Route"))[0]
        for fn in self.class_methods(rel, cls):
            own = self.marks_of(fn.decorators)
            if not re.search(r"\bpublic\b", self.head(rel, fn)) or "NonAction" in own or page and not fn.name.startswith("On"):
                continue
            hit = next((m for m in own if m in _ASPNET), None)
            part = self.paths(own.get(hit) if hit else None)[0] or self.paths(own.get("Route"))[0]
            verb = _ASPNET.get(hit) or (re.sub(r"^On|Async$", "", fn.name).upper() if page else "GET")
            path = join_path(part) if part.startswith(("/", "~/")) else join_path(prefix, part) if prefix or part else join_path(
                short, "" if page else fn.name)
            path = path.replace("~/", "/").replace("[controller]", short.lower()).replace("[action]", fn.name.lower())
            guards = self.own_guards(rel, *c.decorators, *fn.decorators)
            wide = self.global_guard("csharp")
            if wide:
                guards.insert(0, wide[0])
            if (own.keys() | marks.keys()) & {"AllowAnonymous"}:
                guards = []
            self.add_route((rel, fn.qual, path), method=verb, path=path, framework="ASP.NET Core", rel=rel, qual=fn.qual, line=fn.line,
                           order=self.tick(), guards=guards, this=self.instance(rel, cls), args=[self.web_param(rel, fn, p, path) for p in fn.params])

    def minimal_api(self, f) -> None:
        """app.MapGet("/x", ...) nằm trong Program.cs, Main hoặc một hàm mở rộng."""
        from ..scan.values import State
        for fn in list(f.module.funcs.values()):
            if fn.kind == "method" and any(isinstance(n, ir.Attr) and re.fullmatch(r"Map(Get|Post|Put|Patch|Delete)", n.name) for n in ir.walk(fn.body)):
                self.guarded(lambda: self.invoke(f.rel, fn, self.guess_params(f.rel, fn), {}, None, State(), None,
                                                 self.instance(f.rel, fn.cls) if fn.cls else None, None), (f.rel, fn.qual))

    def plain_php(self, f) -> None:
        body = f.module.funcs[ir.MODULE].body
        used = {n.id for n in ir.walk(body) if isinstance(n, ir.Name) and n.id in ("$_GET", "$_POST", "$_REQUEST", "$_FILES", "$_COOKIE")}
        if not used:
            return
        guards = []
        for spec in f.module.stars:
            target = self.p.resolve(f.rel, spec)
            text = self.p.files[target].text if target else ""
            if _BODY_AUTH.search(text) and re.search(r"\b(exit|die)\b|header\(\s*['\"]Location", text):
                guards.append({"name": spec, "file": target, "line": 1, "auth": True, "admin": bool(_ADMIN.search(spec))})
        self.add_route((f.rel, ir.MODULE), method="POST" if used == {"$_POST"} else "ANY", path="/" + f.rel, framework="PHP", rel=f.rel,
                       qual=ir.MODULE, line=1, order=self.tick(), guards=guards)

    # ================= lời gọi khai báo endpoint =================
    def backend_call(self, path, obj, name, args, n, s, fr):
        """Laravel Route::..., ASP.NET Core app.Map..., và các hàm get của Java."""
        from ..scan.values import Val
        lang = self.p.files[fr.rel].lang
        if path == "file_get_contents" and args and args[0].const == "php://input":
            return self.remote(fr.rel, n.line, "thân yêu cầu (php://input)", keyed=True)
        if path == "header" and args and args[0].text:
            m = re.match(r"\s*content-type\s*:\s*(.+)", args[0].text, re.I)
            s.ctype = m.group(1).strip() if m else s.ctype
            return Val(const=None)
        if obj is None:
            return None
        if obj.ident:
            return Val(ident=True, path=f"{path}()")
        if name in ("setContentType", "contentType") and args:
            s.ctype = self.text_of(args[0]) or args[0].path or s.ctype
        if lang == "java" and not args and obj.ref is None and (obj.fields is not None or obj.rows is not None or obj.keyed):
            m = re.fullmatch(r"(?:get|is)([A-Z]\w*)", name)
            field = name if obj.fields and name in obj.fields else m and m.group(1)[0].lower() + m.group(1)[1:]
            if field and field != "class" and not fr.lang.remote(path + "()"):
                return self.attr(obj, field, s, fr, n.line)
        if lang == "csharp":
            return self.map_call(obj, name, args, n, fr)
        if lang == "php" and ((obj.path or "").split("()")[0] in ("Route", "$app", "$router") or isinstance(obj.args, dict) and "laravel" in obj.args):
            return self.laravel(obj, name, args, n, s, fr)
        return None

    def map_call(self, obj, name, args, n, fr):
        from ..scan.values import Val
        box = obj.args.get("aspnet") if isinstance(obj.args, dict) else None
        if name == "RequireAuthorization" and box:
            g = {"name": "RequireAuthorization()", "file": fr.rel, "line": n.line, "auth": True, "admin": False}
            box["guards"].append(g)
            return obj
        if name == "MapGroup" and args:
            return Val(args={"aspnet": {"prefix": join_path(box["prefix"] if box else "", self.text_of(args[0])), "guards": list(box["guards"]) if box else []}})
        if not re.fullmatch(r"Map(Get|Post|Put|Patch|Delete)", name) or len(args) < 2 or not (args[1].ref and args[1].ref[0] == "f"):
            return None
        _, rel, qual = args[1].ref
        fn, path = self.p.files[rel].module.funcs[qual], join_path(box["prefix"] if box else "", self.text_of(args[0]))
        guards = list(box["guards"]) if box else []
        if box:
            box.setdefault("made", []).append(guards)
        self.add_route((rel, qual, path), method=name[3:].upper(), path=path, framework="ASP.NET Core", rel=rel, qual=qual, line=n.line, src=fr.rel,
                       order=self.tick(), guards=guards, closure=(args[1].args or {}).get("closure"),
                       args=[self.web_param(rel, fn, p, path, minimal=True) for p in fn.params])
        return Val(args={"aspnet": {"prefix": path, "guards": guards}})

    def laravel(self, obj, name, args, n, s, fr):
        """Route::middleware('auth')->prefix('x')->group(fn) và Route::get('/x', [C::class, 'show'])."""
        from ..scan.values import Val
        box = dict(obj.args["laravel"]) if isinstance(obj.args, dict) else {}
        top = self.groups[-1] if self.groups else {"prefix": "", "guards": []}
        prefix, guards = box.get("prefix", ""), list(box.get("guards", []))
        done = lambda **kw: Val(args={"laravel": {"prefix": prefix, "guards": guards, **kw}})   # noqa: E731
        if name == "middleware":
            names = [x for a in args for x in (a.items or [a])]
            new = [{"name": f"middleware('{self.text_of(x)}')", "file": fr.rel, "line": n.line,
                    "auth": bool(_AUTH.search(self.text_of(x))) and self.text_of(x) != "guest", "admin": bool(_ADMIN.search(self.text_of(x)))} for x in names]
            for r in box.get("routes", ()):
                r.guards += new
            guards += new
            return done(routes=box.get("routes", ()))
        if name in ("prefix", "controller"):
            if name == "prefix":
                prefix = join_path(prefix, self.text_of(args[0]))
                return done()
            return Val(args={"laravel": {"prefix": prefix, "guards": guards, "controller": args[0]}})
        if name == "group" and args:
            opts = args[0].fields or {}
            if "prefix" in opts:
                prefix = join_path(prefix, self.text_of(opts["prefix"]))
            for x in (opts["middleware"].items or [opts["middleware"]]) if "middleware" in opts else ():
                guards.append({"name": f"middleware('{self.text_of(x)}')", "file": fr.rel, "line": n.line, "auth": bool(_AUTH.search(self.text_of(x))),
                               "admin": bool(_ADMIN.search(self.text_of(x)))})
            self.groups.append({"prefix": join_path(top["prefix"], prefix), "guards": top["guards"] + guards,
                                "controller": box.get("controller") or top.get("controller")})
            self.callbacks(args[-1:], [], n, s, fr)
            self.groups.pop()
            return done()
        if name in ("resource", "apiResource") and len(args) > 1:
            made = [self.laravel_route(verb, join_path(top["prefix"], prefix, self.text_of(args[0]), more), args[1], action,
                                       top["guards"] + guards, n, fr) for action, (verb, more) in _RESOURCE.items()]
            return done(routes=[r for r in made if r])
        if name in (HTTP | {"any", "match"}) - {"all", "head"} and args:
            at = 1 if name == "match" else 0
            target = args[at + 1] if len(args) > at + 1 else None
            if target is None:
                return None
            ref, action = target, "__invoke"
            if target.items and len(target.items) > 1:
                ref, action = target.items[0], self.text_of(target.items[1])
            elif isinstance(target.const, str):
                cls, _, act = target.const.rpartition("@")
                found = self.class_of(fr.rel, cls.rsplit("\\", 1)[-1]) if cls else None
                ref, action = Val(ref=("c", *found)) if found else top.get("controller") or box.get("controller") or target, act
            r = self.laravel_route("ANY" if name in ("any", "match") else name.upper(), join_path(top["prefix"], prefix, self.text_of(args[at])), ref,
                                   action, top["guards"] + guards, n, fr)
            return done(routes=[r] if r else [])
        return obj if box else None

    def laravel_route(self, verb, path, target, action, guards, n, fr):
        from ..scan.values import Val
        this = closure = None
        if target.ref and target.ref[0] == "c":
            hit = self.find_method(*target.ref[1:], action)
            if not hit:
                return None
            rel, qual, this = *hit, self.instance(*target.ref[1:])
            ctor = self.find_method(*target.ref[1:], "constructor")
            text = self.p.source(ctor[0], self.p.files[ctor[0]].module.funcs[ctor[1]]) if ctor else ""
            guards = guards + [{"name": f"middleware('{m}')", "file": rel, "line": 1, "auth": bool(_AUTH.search(m)), "admin": bool(_ADMIN.search(m))}
                               for m in re.findall(r"middleware\(\s*\[?['\"]([\w:]+)", text)]
        elif target.ref and target.ref[0] == "f":
            _, rel, qual = target.ref
            closure = (target.args or {}).get("closure")
        else:
            return None
        fn = self.p.files[rel].module.funcs[qual]
        names, args = re.findall(r"\{(\w+)\??\}", path), []
        for p in fn.params:
            kind, _ = words(p.ann)
            typed = self.typed(rel, p.ann, p.name)
            if kind in NUMERIC:
                names = names[1:]
                args.append(self.remote(rel, fn.line, f"{p.name} trong địa chỉ", numeric=True))
            elif typed is not None and not (p.name.lstrip("$") in names and typed.ref):
                args.append(typed)
            elif names and not kind or kind == "string":
                names = names[1:]
                args.append(self.remote(rel, fn.line, f"{p.name} trong địa chỉ", seg=True))
            else:
                args.append(typed or Val(opaque=f"tham số {p.name}"))
        return self.add_route((rel, qual, verb, path), method=verb, path=path, framework="Laravel", rel=rel, qual=qual, line=fn.line,
                              order=self.tick(), guards=list(guards), args=args, this=this, closure=closure)
