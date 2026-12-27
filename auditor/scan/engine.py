"""Đi theo dữ liệu qua từng câu lệnh, qua nhiều hàm và nhiều file, để biết giá trị nào chạm điểm nhạy cảm.

Mỗi hàm được chạy trừu tượng một lần cho mỗi kiểu đối số khác nhau; kết quả được nhớ lại như bản tóm tắt.
"""
import re
import sys
from dataclasses import dataclass, field

from ..index import ir
from ..index.backends import Backends
from ..index.project import JS_LANGS, NAMESPACED, Project
from ..index.routes import Frameworks
from . import catalog
from .calls import Calls
from .config_rules import ConfigRules
from .data import DataAccess
from .values import (DANGER, MISSING, NOTHING, Facts, Proof, Source, State, Step, Taint, Val, join, merge, merge_taints)

MAX_DEPTH = 6
SHALLOW_DEPTH = 2       # Java, PHP, C#: đủ cho chuỗi controller, service, repository
MAX_CONTEXTS = 120
FUEL = 400_000
_TRUSTED = re.compile(
    r"^(os|sys|math|string|uuid|time|datetime|random|secrets|platform|decimal|process|Date|Math|crypto|path|config|settings|"
    r"django\.conf|flask\.current_app|flask\.Flask\(\)\.config|environ|dotenv|System|Environment|\$_SERVER|\$_ENV|__DIR__|__FILE__|DIRECTORY_SEPARATOR|__file__|__name__|__dirname|__filename|import\.meta)\b")
_CONFIG = re.compile(r"(^|\.)(config|settings|env|environ)(\.|$)", re.I)


class OutOfFuel(Exception):
    pass


@dataclass(slots=True, eq=False)
class Obs:
    """Một lần quan sát thấy dữ liệu chạm điểm nhạy cảm, trong một hoàn cảnh gọi cụ thể."""
    rule: str
    rel: str
    line: int
    end_line: int
    qual: str
    taints: tuple[Taint, ...]
    opaque: str
    composed: tuple | None
    auth: Proof | None
    what: str
    query: object = None
    weak: str = ""
    roots: set = field(default_factory=set)
    routes: set = field(default_factory=set)


@dataclass(slots=True)
class Frame:
    rel: str
    fn: ir.Func
    lang: catalog.Language
    js: bool
    depth: int
    bare: bool = False      # Java, C#: gọi trường và hàm của chính lớp mà không cần this
    php: bool = False
    closure: dict | None = None
    this: Val | None = None
    params: frozenset = frozenset()
    ext: dict = field(default_factory=dict)
    obs: list = field(default_factory=list)
    writes: list = field(default_factory=list)
    returns: list = field(default_factory=list)
    loops: list = field(default_factory=list)
    outer: dict = field(default_factory=dict)


@dataclass(slots=True)
class Summary:
    ret: Val
    arg_ids: list
    facts: Facts
    heap: list
    obs: list
    writes: list
    cond: tuple
    never: bool
    outer: dict


class Engine(Calls, DataAccess, Backends, Frameworks, ConfigRules):
    def __init__(self, project: Project, log=None):
        self.p = project
        self.log = log or (lambda text: None)
        self.modules: dict[str, State] = {}
        self.summaries: dict = {}
        self.contexts: dict = {}
        self.active: set = set()
        self.looking: set = set()
        self.reached: set = set()
        self.observed: dict[int, Obs] = {}
        self.closures: dict = {}
        self.edges: dict = {}
        self.instances: dict = {}
        self.class_vals: dict = {}
        self.errors: list[str] = []
        self.root = ("", "")
        self.route = None
        self.trusted: tuple = ()        # trường của yêu cầu đã bị middleware ghi đè bằng danh tính lấy từ token
        self.fuel = FUEL
        self.methods: dict[str, list] = {}
        for f in project.code:
            for c in f.module.classes.values():
                for name, qual in c.methods.items():
                    self.methods.setdefault(name, []).append((f.rel, qual, c.qual))
        self.impls: dict[str, list] = {}        # tên interface -> các lớp cài đặt
        for f in project.code:
            if f.lang in NAMESPACED:
                for c in f.module.classes.values():
                    for b in c.bases:
                        self.impls.setdefault(re.sub(r"<.*", "", b).rsplit(".", 1)[-1], []).append((f.rel, c.qual))
        self.start_frameworks()
        self.dispatch = {getattr(ir, k[2:]): getattr(self, k) for k in dir(self) if k.startswith("x_")}

    # ================= chạy toàn dự án =================
    def run(self, progress=None) -> "Engine":
        code = self.p.code
        for f in code:
            self.guarded(lambda f=f: self.module_state(f.rel), (f.rel, ir.MODULE))
        self.find_routes()
        done = 0
        total = len(self.routes) + sum(len(f.module.funcs) for f in code)
        for r in self.routes:
            self.guarded(lambda r=r: self.run_route(r), (r.rel, r.qual), r)
            done += 1
            if progress:
                progress(done, total, r.rel)
        for f in code:
            for qual, fn in f.module.funcs.items():
                done += 1
                if fn.kind != "module" and (f.rel, qual) not in self.reached:
                    self.guarded(lambda f=f, fn=fn: self.run_alone(f.rel, fn), (f.rel, qual))
            if progress:
                progress(done, total, f.rel)
        return self

    def guarded(self, job, root, route=None) -> None:
        self.root, self.route, self.fuel = root, route, FUEL
        self.active.clear()
        try:
            job()
        except OutOfFuel:
            self.errors.append(f"{root[0]}: hàm {root[1]} quá phức tạp, chỉ phân tích được một phần")
        except RecursionError:
            self.errors.append(f"{root[0]}: hàm {root[1]} lồng quá sâu, chỉ phân tích được một phần")
        except Exception as e:  # một hàm lạ không được làm hỏng kết quả của cả dự án
            tb = e.__traceback__
            while tb.tb_next:
                tb = tb.tb_next
            self.errors.append(f"{root[0]}: hàm {root[1]} gặp lỗi {type(e).__name__}: {e} "
                               f"({tb.tb_frame.f_code.co_name}:{tb.tb_lineno})")
        finally:
            self.route = None

    def run_alone(self, rel: str, fn: ir.Func) -> None:
        """Hàm không thấy ai gọi: chạy với đối số chưa biết."""
        this = self.instance(rel, fn.cls) if fn.cls else None
        values = self.guess_params(rel, fn)
        self.invoke(rel, fn, values, {}, None, State(), None, this, self.closures.get((rel, fn.qual)))

    def observations(self) -> list[Obs]:
        """Bỏ những gì chỉ thấy khi chạy riêng một hàm mà thực ra có nơi khác gọi tới, vì nơi gọi mới cho biết đối số thật."""
        out = []
        for o in self.observed.values():
            roots = {r for r in o.roots if r not in self.reached}
            if roots or o.routes:
                out.append(o)
        return out

    def frame(self, rel: str, fn: ir.Func, depth: int, closure=None, this=None) -> Frame:
        lang = self.p.files[rel].lang
        return Frame(rel, fn, catalog.language(lang), lang in JS_LANGS, depth, lang in ("java", "csharp"), lang == "php", closure, this,
                     frozenset(p.name for p in fn.params))

    def module_state(self, rel: str) -> State:
        s = self.modules.get(rel)
        if s is None:
            fn = self.p.files[rel].module.funcs[ir.MODULE]
            s = self.modules[rel] = State()
            fr = self.frame(rel, fn, 0)
            root, self.root = self.root, (rel, ir.MODULE)
            live = s
            self.hoist(fn, live, fr)
            end = self.block(fn.body, live, fr)
            final = merge([end, *(x[1] for x in fr.returns)]) or live
            self.settle(final)
            self.modules[rel] = final
            self.root = root
            return final
        return s

    @staticmethod
    def settle(s: State) -> None:
        """Ghi các thuộc tính gán ở mức module vào chính đối tượng, để hàm và file khác nhìn thấy."""
        by_id = {v.vid: v for v in s.vars.values()}
        for (vid, name), x in s.heap.items():
            v = by_id.get(vid)
            if v is None:
                continue
            if name == "[]":
                v.items, v.elem = x.items, x.elem
            elif v.path or v.ref:
                v.memo = {**(v.memo or {}), name: x}
            else:
                v.fields = {**(v.fields or {}), name: x}

    def note(self, fr: Frame, o: Obs) -> None:
        o.roots.add(self.root)
        if self.route is not None:
            o.routes.add(self.route.id)
        self.observed[id(o)] = o
        fr.obs.append(o)

    # ================= tên và thuộc tính =================
    def external(self, fr: Frame, path: str) -> Val:
        v = fr.ext.get(path)
        if v is None:
            v = fr.ext[path] = self.from_path(fr, path, None, 0)
        return v

    def from_path(self, fr: Frame, path: str, parent: Val | None, line: int) -> Val:
        """Giá trị của một đường dẫn tên bên ngoài dự án, ví dụ flask.request.args."""
        if len(path) > 200:
            return Val(opaque="giá trị từ thư viện ngoài")
        if fr.lang.identity(path):
            return Val(path=path, ident=True)
        for cat, hit in (("remote", fr.lang.remote), ("local", fr.lang.local)):
            if hit(path):
                src = Source(cat, fr.rel, line or fr.fn.line, label(path))
                return Val(path=path, taints=[Taint(src, (Step(fr.rel, src.line, "", "source"),))], keyed=True,
                           at=(fr.rel, src.line))
        trusted = _TRUSTED.match(path) or _CONFIG.search(path)
        return Val(path=path, opaque="" if trusted else label(path), at=(fr.rel, line))

    def global_(self, rel: str, name: str) -> Val | None:
        s = self.module_state(rel)
        v = s.vars.get(name)
        if v is not None:
            return s.see(v)
        f = self.p.files[rel]
        m = f.module
        if f.lang in NAMESPACED:
            space, real = m.imports.get(name, ("", name))
            target = self.p.declares(rel, real, space)
            if target and target != rel:
                return self.member(target, real)
            if name in m.imports:
                return self.external(self._outer_frame(rel), real)
        elif name in m.imports:
            return self.imported(rel, *m.imports[name])
        for spec in m.stars:
            target = self.p.resolve(rel, spec)
            if target and not target.endswith("/") and target != rel:
                v = self.member(target, name)
                if v is not None:
                    return v
        return None

    def imported(self, rel: str, spec: str, member: str | None) -> Val:
        target = self.p.resolve(rel, spec)
        js = self.p.files[rel].lang in JS_LANGS
        if target is None:
            base = spec.removeprefix("node:").replace("fs/promises", "fs.promises")
            path = base if member in (None, "default") else f"{base}.{member}"
            return self.external(self._outer_frame(rel), path)
        if member is None:
            return self.exports(target) if js else Val(ref=("m", target))
        v = self.member(target, member)
        return v if v is not None else Val(opaque=member)

    def _outer_frame(self, rel: str) -> Frame:
        fr = self.instances.get(("frame", rel))
        if fr is None:
            fr = self.instances["frame", rel] = self.frame(rel, self.p.files[rel].module.funcs[ir.MODULE], 0)
        return fr

    def exports(self, rel: str) -> Val:
        return self.module_state(rel).vars.get("\0exports") or Val(fields={}, opaque=rel)

    def member(self, target: str, name: str) -> Val | None:
        """Tên do một file xuất ra. Hai file nhập lẫn nhau thì dừng ở vòng thứ nhất."""
        key = (target, name)
        if key in self.looking:
            return None
        self.looking.add(key)
        try:
            return self._member(target, name)
        finally:
            self.looking.discard(key)

    def _member(self, target: str, name: str) -> Val | None:
        if not target.endswith("/") and self.p.files[target].lang in JS_LANGS:
            v = self.exports(target)
            got = self.module_state(target).heap.get((v.vid, name)) or (v.fields or {}).get(name)
            if got is not None:
                return got
            if name == "default":
                return v
            m = self.p.files[target].module
            for spec in m.stars:
                t = self.p.resolve(target, spec)
                if t and t != target:
                    got = self.member(t, name)
                    if got is not None:
                        return got
            return None
        if not target.endswith("/"):
            v = self.global_(target, name)
            if v is not None or not target.endswith("__init__.py"):
                return v
            target = target[:-len("__init__.py")]
        sub = self.p._py_at(target.rstrip("/"), name)
        return Val(ref=("m", sub)) if sub else None

    def attr(self, v: Val, name: str, s: State, fr: Frame, line: int) -> Val:
        v = s.see(v)
        hit = s.heap.get((v.vid, name))
        if hit is not None:
            return s.see(hit)
        if v.fields is not None and name in v.fields:
            return s.see(v.fields[name])
        if v.ref:
            got = self.model_attr(v, name) or self.ref_attr(v, name, s, fr)
            if got is not None:
                return s.see(got)
        if v.memo is None:
            v.memo = {}
        got = v.memo.get(name)
        if got is None:
            got = v.memo[name] = self.fresh_attr(v, name, fr, line)
        return s.see(got)

    def fresh_attr(self, v: Val, name: str, fr: Frame, line: int) -> Val:
        if v.ident or self.trusted and f"{v.path}.{name}" in self.trusted:
            return Val(ident=True, path=v.path and f"{v.path}.{name}")
        path = f"{v.path}.{name}" if v.path and len(v.path) < 160 else None
        if v.keyed and path:
            old = v.taints[0].src if v.taints else None
            if old is None:
                return Val(path=path, opaque=label(path))
            src = Source(old.cat, fr.rel, line, label(path), old.seg)
            return Val(path=path, taints=[Taint(src, (Step(fr.rel, line, "", "source"),))], at=(fr.rel, line))
        if v.taints:
            # tên miền tách ra từ một địa chỉ: nhớ địa chỉ gốc, vì kiểm tên miền chính là kiểm địa chỉ đó
            whole = ([v, *v.args[0]], {}) if name in ("hostname", "netloc", "host", "origin") and isinstance(v.args, tuple) else None
            return Val(path=path, taints=v.taints, opaque=v.opaque, rows=v.rows, owner=self.owner_of(v, name), args=whole)
        if path:
            got = self.from_path(fr, path, v, line)
            if v.rows and not got.taints and not got.ident:
                got.rows, got.owner = v.rows, self.owner_of(v, name)
            return got
        return Val(opaque=v.opaque or name, rows=v.rows, owner=self.owner_of(v, name) or (v.owner if name in ("id", "Id") else None))

    def ref_attr(self, v: Val, name: str, s: State, fr: Frame) -> Val | None:
        kind, rel, *rest = v.ref
        if kind == "m":
            return self.member(rel, name) or Val(opaque=name)
        if kind in ("i", "c"):
            hit = self.find_method(rel, rest[0], name)
            if hit:
                frel, qual = hit
                fn = self.p.files[frel].module.funcs[qual]
                bound = Val(ref=("f", frel, qual), args={"this": v if kind == "i" else None})
                if kind == "i" and any(isinstance(d, ir.Name) and d.id in ("property", "cached_property") for d in fn.decorators):
                    return self.call_value(bound, [], {}, None, s, fr, name)
                return bound
            return self.class_attr(rel, rest[0], name)
        return None

    # ================= lớp =================
    def bases(self, rel: str, cls: str):
        """Các lớp cha: ("in", rel, qual) nếu nằm trong dự án, ("out", đường dẫn) nếu là thư viện."""
        out = self.class_vals.get(("bases", rel, cls))
        if out is None:
            self.class_vals["bases", rel, cls] = out = []
            for text in self.p.files[rel].module.classes[cls].bases:
                first, *rest = re.sub(r"[\[<(].*", "", text).split(".")
                v = self.global_(rel, first)
                st = self.module_state(rel)
                for name in rest:
                    v = v and self.attr(v, name, st, self._outer_frame(rel), 0)
                if v is not None and v.ref and v.ref[0] == "c" and v.ref[1:] != (rel, cls):
                    out.append(("in", *v.ref[1:]))
                else:
                    out.append(("out", v.path if v is not None and v.path else text))
        return out

    def lineage(self, rel: str, cls: str):
        todo, seen = [(rel, cls)], set()
        while todo:
            c = todo.pop(0)
            if c in seen:
                continue
            seen.add(c)
            yield c
            todo += [b[1:] for b in self.bases(*c) if b[0] == "in"]

    def outer_bases(self, rel: str, cls: str) -> list[str]:
        return [b[1] for c in self.lineage(rel, cls) for b in self.bases(*c) if b[0] == "out"]

    def find_method(self, rel: str, cls: str, name: str):
        for r, c in self.lineage(rel, cls):
            qual = self.p.files[r].module.classes[c].methods.get(name)
            if qual:
                return r, qual
        return None

    def class_attr(self, rel: str, cls: str, name: str) -> Val | None:
        for r, c in self.lineage(rel, cls):
            node = self.p.files[r].module.classes[c].attrs.get(name)
            if node is not None:
                key = ("attr", r, c, name)
                if key not in self.class_vals:
                    self.class_vals[key] = Val(opaque=name)
                    self.class_vals[key] = self.x(node, self.module_state(r), self._outer_frame(r))
                return self.class_vals[key]
        return None

    def instance(self, rel: str, cls: str) -> Val:
        """Đối tượng đại diện của một lớp, với các trường do hàm khởi tạo gán."""
        key = (rel, cls)
        if key not in self.instances:
            v = self.instances[key] = Val(ref=("i", rel, cls), fields={})
            hit = self.find_method(rel, cls, "__init__") or self.find_method(rel, cls, "constructor")
            if hit:
                fn = self.p.files[hit[0]].module.funcs[hit[1]]
                s = State()
                self.invoke(hit[0], fn, self.guess_params(hit[0], fn), {}, None, s, None, v, None)
                v.fields.update({k: x for (vid, k), x in s.heap.items() if vid == v.vid})
        return self.instances[key]

    def construct(self, v: Val, args, kwargs, node, s: State, fr: Frame) -> Val:
        _, rel, cls = v.ref
        obj = Val(ref=("i", rel, cls), fields={}, at=(fr.rel, node.line if node else 0))
        hit = self.find_method(rel, cls, "__init__") or self.find_method(rel, cls, "constructor")
        if hit:
            self.invoke(hit[0], self.p.files[hit[0]].module.funcs[hit[1]], args, kwargs, node, s, fr, obj, None)
        else:
            obj.fields.update(kwargs)
            t, o = self.flat([*args, *kwargs.values()], s)
            obj.taints = t
        return obj

    # ================= gọi hàm trong dự án =================
    def invoke(self, rel, fn: ir.Func, args, kwargs, node, s: State, fr: Frame | None, this=None, closure=None) -> Val:
        depth = fr.depth + 1 if fr else 0
        name = fn.name
        if fr is not None:
            self.edges.setdefault((fr.rel, fr.fn.qual, rel, fn.qual), (node.line if node else fn.line, "exact"))
            self.reached.add((rel, fn.qual))
            if node is not None:
                args = [a.stepped(fr.rel, node.line, f"truyền vào {name}()") for a in args]
                kwargs = {k: a.stepped(fr.rel, node.line, f"truyền vào {name}()") for k, a in kwargs.items()}
        deep = self.p.files[rel].lang in catalog.DEEP
        bound = self.bind(rel, fn, args, kwargs, this, s)
        values = [v for v in bound.values()] + ([this] if this is not None else [])
        captured = closure is not None and fn.parent not in (None, ir.MODULE)
        key = (rel, fn.qual, tuple(self.sig(v, s) for v in values), bool(s.auth), s.ctype,
               tuple(sorted(s.owned)), id(closure) if captured else 0, self.trusted)
        old = self.summaries.get(key)
        if old is not None and not captured:
            return self.replay(old, values, s, fr)
        full = self.contexts.get((rel, fn.qual), 0) >= MAX_CONTEXTS
        if key in self.active or depth > (MAX_DEPTH if deep else SHALLOW_DEPTH) or full:
            t, o = self.flat(values, s)
            why = f"chuỗi gọi qua {name}() quá dài hoặc đệ quy"
            return Val(taints=t, opaque=o or f"{name}()").doubt(weak=why)
        self.contexts[rel, fn.qual] = self.contexts.get((rel, fn.qual), 0) + 1
        self.active.add(key)
        inner = self.frame(rel, fn, depth, closure if captured else None, this)
        st = State(dict(bound), dict(s.heap), dict(s.facts), dict(s.owned), s.auth, s.ctype)
        self.hoist(fn, st, inner)
        try:
            end = self.block(fn.body, st, inner)
        finally:
            self.active.discard(key)
        if end is not None:
            inner.returns.append((NOTHING, end, None))
        summary = self.summarize(inner, values, s)
        self.summaries[key] = summary
        return self.replay(summary, values, s, fr)

    def bind(self, rel, fn, args, kwargs, this, s) -> dict[str, Val]:
        params = list(fn.params)
        if fn.kind == "method" and self.p.files[rel].lang == "python" and params and not any(
                isinstance(d, ir.Name) and d.id == "staticmethod" for d in fn.decorators):
            first = params.pop(0)
            out = {first.name: this if this is not None else Val(opaque="self")}
        else:
            out = {}
        args = list(args)
        for i, p in enumerate(params):
            if p.star:
                rest = args[i:]
                t, o = self.flat([*rest, *(v for k, v in kwargs.items() if k not in out)], s)
                out[p.name] = Val(taints=t, opaque=o, items=rest if i < len(args) else None,
                                  fields=dict(kwargs) if i >= len(args) and kwargs else None)
            elif p.name in kwargs:
                out[p.name] = kwargs[p.name]
            elif i < len(args):
                out[p.name] = args[i]
            elif p.default is not None:
                out[p.name] = self.default(rel, p)
            else:
                out[p.name] = Val(const=None)
        return out

    def default(self, rel, p) -> Val:
        return self.x(p.default, self.module_state(rel), self._outer_frame(rel))

    def summarize(self, fr: Frame, values, before: State) -> Summary:
        ids = [v.vid for v in values]
        rets = fr.returns
        if not rets:
            return Summary(NOTHING, ids, Facts(), [], fr.obs, fr.writes, (Facts(), Facts()), True, fr.outer)
        ret = None
        for v, st, n in rets:
            ret = join(ret, st.see(v))
        end = merge([st for _, st, _ in rets])
        wanted = self.inner_ids(values, before)

        def facts(st: State) -> Facts:
            return Facts({k: v for k, v in st.facts.items() if k in wanted and before.facts.get(k) is not v}, st.auth, dict(st.owned))
        yes = no = None
        for v, st, n in rets:
            base = facts(st)
            t, f = v.cond or (Facts(), Facts())
            truth = bool(v.const) if v.is_const else None
            if truth is not False:
                got = base.both(t)
                yes = got if yes is None else yes.common(got)
            if truth is not True:
                got = base.both(f)
                no = got if no is None else no.common(got)
        heap = [(k, v) for k, v in end.heap.items() if before.heap.get(k) is not v]
        return Summary(ret, ids, facts(end), heap, fr.obs, fr.writes, (yes or Facts(), no or Facts()), False, fr.outer)

    def inner_ids(self, values, s) -> set[int]:
        out = set()
        for v in values:
            out.add(v.vid)
            for x in (*(v.items or ()), *(v.fields or {}).values(), *(v.memo or {}).values()):
                out.add(x.vid)
        return out

    def replay(self, m: Summary, values, s: State, fr: Frame | None) -> Val:
        ids = dict(zip(m.arg_ids, (v.vid for v in values)))
        for o in m.obs:
            self.note(fr, o) if fr else self.note_root(o)
        if fr:
            fr.writes += m.writes
        elif self.route is not None:
            self.route.writes += m.writes
        if m.never:
            s.dead_end = True
            return NOTHING

        def moved(f: Facts) -> Facts:
            return Facts({ids.get(k, k): v if ids.get(k, k) == k else v.copy(vid=ids[k]) for k, v in f.vals.items()}, f.auth, f.owned)
        moved(m.facts).apply(s)
        for (vid, name), v in m.heap:
            s.heap[ids.get(vid, vid), name] = v
        for k, v in m.outer.items():
            if k in s.vars:
                s.vars[k] = join(s.vars[k], v)
        for old, v in zip(m.arg_ids, values):
            if m.ret.vid == old:
                return s.see(v)
        ret = m.ret
        if m.cond[0].vals or m.cond[0].auth or m.cond[1].vals or m.cond[1].auth or m.cond[0].owned or m.cond[1].owned:
            ret = ret.copy(cond=(moved(m.cond[0]), moved(m.cond[1])))
        return ret

    def note_root(self, o: Obs) -> None:
        o.roots.add(self.root)
        if self.route is not None:
            o.routes.add(self.route.id)
        self.observed[id(o)] = o

    def sig(self, v: Val, s: State, depth: int = 0):
        v = s.see(v)
        c = v.const if v.is_const and not isinstance(v.const, (list, dict)) else None
        base = (v.is_const, type(c).__name__, c, tuple(t.key for t in v.taints), v.path, v.ref, v.ident, bool(v.opaque), v.norm,
                id(v.rows) if v.rows else 0, v.text if v.parts else None, bool(v.owner))
        if depth >= 2:
            return base
        extra = [(k, self.sig(x, s, depth + 1)) for (vid, k), x in s.heap.items() if vid == v.vid] if s.heap else []
        return (*base, tuple(self.sig(x, s, depth + 1) for x in v.items or ()),
                tuple((k, self.sig(x, s, depth + 1)) for k, x in (v.fields or {}).items()), tuple(extra))

    def flat(self, values, s: State, depth: int = 0) -> tuple[tuple, str]:
        """Mọi nguồn dữ liệu và chỗ chưa rõ nằm trong các giá trị, kể cả trong danh sách và bảng lồng nhau."""
        groups, opaque = [], ""
        for v in values:
            if v is None:
                continue
            v = s.see(v)
            groups.append(v.taints)
            opaque = opaque or v.opaque
            if depth < 3:
                inner = [*(v.items or ()), *(v.fields or {}).values()]
                if v.elem is not None:
                    inner.append(v.elem)
                if s.heap:
                    inner += [x for (vid, _), x in s.heap.items() if vid == v.vid]
                if inner and v.ref is None:
                    t, o = self.flat(inner, s, depth + 1)
                    groups.append(t)
                    opaque = opaque or o
        return merge_taints(*groups), opaque

    # ================= câu lệnh =================
    def hoist(self, fn: ir.Func, s: State, fr: Frame) -> None:
        if fr.js or fr.php:
            for st in fn.body:
                if isinstance(st, ir.Assign) and isinstance(st.value, ir.Lambda) and isinstance(st.target, ir.Name):
                    s.vars[st.target.id] = self.x_Lambda(st.value, s, fr)

    def block(self, body, s: State, fr: Frame) -> State | None:
        for st in body:
            s = self.stmt(st, s, fr)
            if s is None or s.dead_end:
                return None
        return s

    def stmt(self, n, s: State, fr: Frame) -> State | None:
        return getattr(self, "s_" + type(n).__name__)(n, s, fr)

    def s_Eval(self, n, s, fr):
        self.x(n.value, s, fr)
        return s

    def s_Assign(self, n, s, fr):
        v = self.x(n.value, s, fr)
        if s.dead_end:
            return s
        if isinstance(n.value, ir.Lambda):
            self.on_function(n.value.func, v, s, fr)
        self.store(n.target, v.stepped(fr.rel, n.line), s, fr, n)
        return s

    def store(self, target, v: Val, s: State, fr: Frame, at) -> None:
        if isinstance(target, ir.Name):
            if fr.closure is not None and fr.js and target.id in fr.closure and target.id not in s.vars and target.id not in fr.params:
                fr.outer[target.id] = v
            if fr.bare and fr.this is not None and target.id not in s.vars and target.id not in fr.params and self.has_field(fr.this, target.id):
                s.heap[fr.this.vid, target.id] = v
                return
            s.vars[target.id] = v
        elif isinstance(target, ir.Attr):
            if target.name == "exports" and isinstance(target.obj, ir.Name) and target.obj.id == "module":
                s.vars["\0exports"] = v
                return
            if isinstance(target.obj, ir.Name) and target.obj.id == "exports" or (
                    isinstance(target.obj, ir.Attr) and target.obj.name == "exports" and isinstance(target.obj.obj, ir.Name)
                    and target.obj.obj.id == "module"):
                base = s.vars.get("\0exports")
                if base is None:
                    base = s.vars["\0exports"] = Val(fields={})
                s.heap[base.vid, target.name] = v
                return
            obj = self.x(target.obj, s, fr)
            spec = fr.lang.assign_sinks.get(target.name)
            if spec:
                bad = getattr(self, "when_" + spec["when"])(v, "", obj, target.name, [v], {}, at, s, fr) if "when" in spec else v
                if bad is not None:
                    self.sink(spec["rule"], bad, at, s, fr, target.name)
            self.on_assign_attr(obj, target.name, v, at, s, fr)
            s.heap[obj.vid, target.name] = v
        elif isinstance(target, ir.Index) and isinstance(target.key, ir.Call) and getattr(target.key.func, "id", "") == "%next":
            obj = self.x(target.obj, s, fr)             # $a[] = x của PHP
            if self.special("?.push", obj, "push", [v], {}, at, s, fr) is None:
                s.heap[obj.vid, "*"] = join(s.heap.get((obj.vid, "*")), v)
        elif isinstance(target, ir.Index):
            obj, key = self.x(target.obj, s, fr), self.x(target.key, s, fr)
            if key.is_const:
                self.on_assign_attr(obj, str(key.const), v, at, s, fr)
                s.heap[obj.vid, str(key.const)] = v
            else:
                s.heap[obj.vid, "*"] = join(s.heap.get((obj.vid, "*")), v)
        elif isinstance(target, ir.Seq):
            for i, t in enumerate(target.items):
                self.store(t.value if isinstance(t, ir.Star) else t, self.at(v, i, s, fr, at.line), s, fr, at)
        elif isinstance(target, ir.Star):
            self.store(target.value, v, s, fr, at)

    def s_Return(self, n, s, fr):
        v = self.x(n.value, s, fr) if n.value is not None else NOTHING
        if not s.dead_end:
            self.on_return(v, n, s, fr)
            fr.returns.append((v, s, n))
        return None

    def s_Raise(self, n, s, fr):
        if n.value is not None:
            self.x(n.value, s, fr)
        return None

    def split(self, test, s: State, fr: Frame) -> tuple[State, State, Val]:
        v = self.x(test, s, fr)
        yes, no = self.truth(v, test, fr)
        return yes.apply(s.fork()), no.apply(s.fork()), v

    def s_If(self, n, s, fr):
        a, b, v = self.split(n.test, s, fr)
        if s.dead_end:
            return None
        first, second = self.block(n.body, a, fr), self.block(n.orelse, b, fr)
        if v.is_const and isinstance(v.const, bool) and not isinstance(n.test, ir.Name):
            return first if v.const else second
        return merge([first, second])

    def s_Loop(self, n, s, fr):
        source = self.x(n.iter, s, fr) if n.iter is not None else None
        head, out = s, None
        for turn in range(2):
            body = head.fork()
            if n.target is not None:
                item = self.element(source, body, fr, n.line)
                self.store(n.target, item.stepped(fr.rel, n.line), body, fr, n)
            leave = head
            if n.test is not None:
                body, leave, _ = self.split(n.test, body, fr)
            fr.loops.append([])
            end = self.block(n.body, body, fr)
            jumps = fr.loops.pop()
            out = merge([leave, end, *jumps])
            if turn or self.settled(head, out):
                break
            head = out
        return out

    @staticmethod
    def settled(a: State, b: State) -> bool:
        def shape(v):
            return {t.key for t in v.taints}, v.opaque != "", v.composed
        return len(a.heap) == len(b.heap) and all(
            k not in a.vars or v is a.vars[k] or shape(v) == shape(a.vars[k]) for k, v in b.vars.items())

    def s_Try(self, n, s, fr):
        before = s.fork()
        end = self.block(n.body, s, fr)
        entry = merge([before, end.fork() if end else None])
        ends = [end]
        for h in n.handlers:
            ends.append(self.block(h, entry.fork(), fr))
        out = merge(ends)
        if n.final:
            after = self.block(n.final, out or before.fork(), fr)
            return after if out is not None else None
        return out

    def s_With(self, n, s, fr):
        for expr, target in n.items:
            v = self.x(expr, s, fr)
            if target is not None:
                self.store(target, v, s, fr, n)
        return self.block(n.body, s, fr)

    def s_Jump(self, n, s, fr):
        if fr.loops:
            fr.loops[-1].append(s)
        return None

    # ================= biểu thức =================
    def x(self, n, s: State, fr: Frame) -> Val:
        if n is None:
            return NOTHING
        self.fuel -= 1
        if self.fuel < 0:
            raise OutOfFuel
        return s.see(self.dispatch[type(n)](n, s, fr))

    def x_Name(self, n, s, fr):
        v = s.vars.get(n.id)
        if v is None and fr.closure is not None:
            v = fr.closure.get(n.id)
        if v is None and n.id == "this" and fr.this is not None:
            v = fr.this
        if v is None and fr.bare and fr.this is not None:
            v = self.own(fr.this, n.id, s, fr)
        if v is None and n.id not in ("module", "exports"):
            v = self.global_(fr.rel, n.id)
        return v if v is not None else self.external(fr, n.id)

    def has_field(self, this: Val, name: str) -> bool:
        return bool(this.ref) and any(name in self.p.files[r].module.classes[c].attrs for r, c in self.lineage(*this.ref[1:]))

    def own(self, this: Val, name: str, s, fr) -> Val | None:
        """Tên đứng một mình trong một lớp Java, C#: trường hoặc hàm của lớp, hay thuộc tính thừa kế từ Controller."""
        if not this.ref:
            return None
        if (this.vid, name) in s.heap or name in (this.fields or {}) or self.has_field(this, name) or self.find_method(*this.ref[1:], name):
            return self.attr(this, name, s, fr, fr.fn.line)
        if name in ("User", "Request", "Response", "HttpContext") and any(
                re.search(r"Controller|PageModel|Hub$", b) for b in self.outer_bases(*this.ref[1:])):
            return self.external(fr, "req:aspnet." + name)
        return None

    def x_Const(self, n, s, fr):
        return Val(const=n.value, at=(fr.rel, n.line))

    def x_Regex(self, n, s, fr):
        return Val(path="%regex", args=([Val(const=n.pattern)], {}))

    def x_Attr(self, n, s, fr):
        return self.attr(self.x(n.obj, s, fr), n.name, s, fr, n.line)

    def x_Index(self, n, s, fr):
        obj, key = self.x(n.obj, s, fr), self.x(n.key, s, fr)
        return self.index(obj, key, s, fr, n.line)

    def index(self, obj: Val, key: Val, s: State, fr: Frame, line: int) -> Val:
        if key.is_const and key.const is not None:
            if isinstance(key.const, int) and not isinstance(key.const, bool):
                return self.at(obj, key.const, s, fr, line)
            return self.attr(obj, str(key.const), s, fr, line)
        if obj.keyed and obj.path:
            return self.attr(obj, "[...]", s, fr, line)
        whole = self.contents(obj, s)
        t, o = self.flat([whole], s)
        if not t and not o and (whole.items or whole.fields):
            out = None
            for x in (*(whole.items or ()), *(whole.fields or {}).values()):
                out = join(out, x)
            return out.copy(vid=None, at=whole.at)     # tra bảng hằng: kết quả luôn là một giá trị viết sẵn trong mã
        return Val(taints=t, opaque=o or ("" if t else "phần tử của danh sách"), rows=obj.rows)

    def contents(self, v: Val, s: State) -> Val:
        return s.heap.get((v.vid, "[]"), v)

    def at(self, v: Val, i: int, s: State, fr: Frame, line: int) -> Val:
        v = self.contents(s.see(v), s)
        if v.items is not None and -len(v.items) <= i < len(v.items):
            return s.see(v.items[i])
        if v.keyed:
            return self.attr(v, str(i), s, fr, line)
        return self.element(v, s, fr, line)

    def element(self, v: Val | None, s: State, fr: Frame, line: int) -> Val:
        if v is None:
            return Val(opaque="phần tử")
        v = self.contents(s.see(v), s)
        if v.items is not None or v.elem is not None:
            out = v.elem
            for x in v.items or ():
                out = join(out, s.see(x))
            return out.copy(vid=None) if out is not None else Val(const=None)
        if v.fields:
            return Val(parts=[""], at=v.at, taints=v.taints)      # duyệt một bảng hằng chỉ cho ra tên khóa
        if v.keyed and v.path:
            return self.attr(v, "[...]", s, fr, line)
        return Val(taints=v.taints, opaque=v.opaque or ("" if v.taints else "phần tử"), rows=v.rows, ident=v.ident)

    def x_Call(self, n, s, fr):
        return self.call(n, s, fr)

    def x_Star(self, n, s, fr):
        return self.x(n.value, s, fr)

    def x_Concat(self, n, s, fr):
        parts, composed, line = [], None, None
        values = []
        for p in n.parts:
            v = self.x(p, s, fr)
            values.append(v)
            composed = composed or v.composed
            if not isinstance(p, ir.Const) and (n.style != "+" or not isinstance(v.const, str)) and line is None:
                line = (fr.rel, p.line)
            if v.is_const and not isinstance(v.const, bool) and v.const is not None:
                v_parts = [str(v.const)]
            elif v.parts is not None:
                v_parts = v.parts
            else:
                v_parts = [v]
            for q in v_parts:
                if isinstance(q, str) and parts and isinstance(parts[-1], str):
                    parts[-1] += q
                else:
                    parts.append(q)
        t, o = self.flat(values, s)
        parts = parts[:80]
        const = parts[0] if len(parts) == 1 and isinstance(parts[0], str) else MISSING
        path = "pathlib.Path()" if any(v.path == "pathlib.Path()" for v in values) else None
        return Val(taints=t, opaque=o, parts=parts, const=const, composed=line or composed, at=(fr.rel, n.line), path=path)

    def x_Seq(self, n, s, fr):
        items, elem = [], None
        for i in n.items:
            v = self.x(i, s, fr)
            if isinstance(i, ir.Star):
                inner = self.contents(v, s)
                if inner.items is not None:
                    items += inner.items
                else:
                    elem = join(elem, self.element(inner, s, fr, n.line))
            else:
                items.append(v)
        if elem is not None:
            for v in items:
                elem = join(elem, v)
            return Val(elem=elem, at=(fr.rel, n.line))
        return Val(items=items, at=(fr.rel, n.line))

    def x_Map(self, n, s, fr):
        fields, extra = {}, []
        for k, v in n.items:
            val = self.x(v, s, fr)
            if isinstance(k, ir.Node):
                key = self.x(k, s, fr)
                if key.is_const:
                    fields[str(key.const)] = val
                else:
                    extra.append(val)
            elif k is None:
                fields.update(val.fields or {})
                if val.fields is None:
                    extra.append(val)
            else:
                fields[str(k)] = val
        t, o = self.flat(extra, s)
        return Val(fields=fields, taints=t, opaque=o, at=(fr.rel, n.line))

    def branch(self, a: State, b: State, va: Val, vb: Val, s: State) -> Val:
        """Gộp giá trị của hai nhánh trong một biểu thức; nhánh nào thoát hàm thì bỏ."""
        if a.dead_end or b.dead_end:
            alive, v = (b, vb) if a.dead_end else (a, va)
            s.facts, s.auth, s.owned = alive.facts, alive.auth, alive.owned
            s.dead_end = alive.dead_end
            return alive.see(v)
        for part in (a, b):
            for k, v in part.heap.items():
                if s.heap.get(k) is not v:
                    s.heap[k] = v
            for k, v in part.vars.items():
                if s.vars.get(k) is not v:
                    s.vars[k] = v
        return join(a.see(va), b.see(vb))

    def x_Cond(self, n, s, fr):
        a, b, _ = self.split(n.test, s, fr)
        va, vb = self.x(n.then, a, fr), self.x(n.other, b, fr)
        return self.branch(a, b, va, vb, s)

    def x_Bool(self, n, s, fr):
        left, right = n.items
        a = self.x(left, s, fr)
        yes, no = self.truth(a, left, fr)
        t = (yes if n.op == "and" else no).apply(s.fork())
        b = self.x(right, t, fr)
        yes2, no2 = self.truth(b, right, fr)
        rest = (no if n.op == "and" else yes).apply(s.fork())
        out = self.branch(rest, t, a if n.op == "or" else NOTHING, b, s)
        cond = (yes.both(yes2), no.common(no2)) if n.op == "and" else (yes.common(yes2), no.both(no2))
        return out.copy(vid=None if out.vid != a.vid else out.vid, cond=cond)

    def x_Not(self, n, s, fr):
        v = self.x(n.value, s, fr)
        yes, no = self.truth(v, n.value, fr)
        return Val(cond=(no, yes), at=(fr.rel, n.line))

    def truth(self, v: Val, node, fr: Frame) -> tuple[Facts, Facts]:
        if v.cond is not None:
            return v.cond
        if v.ident:
            return Facts(auth=Proof("auth_guard", fr.rel, node.line)), Facts()
        return Facts(), Facts()

    def x_Cmp(self, n, s, fr):
        a, b = self.x(n.left, s, fr), self.x(n.right, s, fr)
        condition = self.column_compare(a, b)
        if condition is not None:
            return condition
        if n.op in ("==", "!=") and a.is_const and b.is_const and not isinstance(n.left, ir.Name) and a.const is not None:
            return Val(const=(a.const == b.const) == (n.op == "=="))
        return Val(cond=self.compare(n.op, a, b, n, s, fr), at=(fr.rel, n.line))

    def x_Bin(self, n, s, fr):
        a, b = self.x(n.left, s, fr), self.x(n.right, s, fr)
        if n.op == "/" and (a.path or "").startswith("pathlib."):
            t, o = self.flat([a, b], s)
            return Val(taints=t, opaque=o, path="pathlib.Path()", at=(fr.rel, n.line))
        t, o = self.flat([a, b], s)
        v = Val(taints=t, opaque=o)
        if fr.js and n.op in ("-", "*", "/", "%", "u+", "u-", "|", "&", ">>", ">>>", "<<", "**", "++"):
            return v.cleaned([*DANGER, "ssrf"], Proof("numeric_cast", fr.rel, n.line)).copy(opaque="")
        return v

    def x_Let(self, n, s, fr):
        v = self.x(n.value, s, fr).stepped(fr.rel, n.line)
        self.store(n.target, v, s, fr, n)
        return v

    def x_Lambda(self, n, s, fr):
        closure = s.vars if fr.closure is None else {**fr.closure, **s.vars}
        key = (fr.rel, n.func)
        if fr.fn.kind != "module":
            self.closures[key] = closure
        return Val(ref=("f", *key), args={"closure": closure if fr.fn.kind != "module" else None}, at=(fr.rel, n.line))

    def x_ClassRef(self, n, s, fr):
        key = (fr.rel, n.cls)
        v = self.class_vals.get(key)
        if v is None:
            v = self.class_vals[key] = Val(ref=("c", *key), at=(fr.rel, n.line))
            self.on_class(fr.rel, n.cls, v, s, fr)
        return v

    def x_Comp(self, n, s, fr):
        inner = s.fork()
        for kind, a, b in n.clauses:
            if kind == "for":
                item = self.element(self.x(b, inner, fr), inner, fr, n.line)
                self.store(a, item, inner, fr, n)
            else:
                inner, _, _ = self.split(a, inner, fr)
        out = None
        for e in n.elts:
            out = join(out, self.x(e, inner, fr))
        return Val(elem=out, at=(fr.rel, n.line))

    def x_Other(self, n, s, fr):
        t, o = self.flat([self.x(c, s, fr) for c in n.children], s)
        return Val(taints=t, opaque=o)


def label(path: str) -> str:
    """Tên dễ đọc của một nguồn: flask.request.args.q thành request.args.q."""
    path = re.sub(r"^req:(express|koa|next)", "req", path)
    path = re.sub(r"^req:aspnet\.(HttpContext\.)?(Request\b)?", "Request", path)
    path = re.sub(r"^(\$_\w+)\.([^.\[]+)", r"\1['\2']", path)
    path = re.sub(r"^res:\w+", "res", path)
    path = re.sub(r"^req:\w+", "request", path)
    return re.sub(r"^(flask|quart|bottle)\.", "", path).replace(".[...]", "[...]")


def analyze(project: Project, log=None, progress=None) -> Engine:
    """Chạy bộ phân tích trong luồng có ngăn xếp lớn, vì mã lồng sâu cần đệ quy sâu."""
    import threading
    box: list = []
    sys.setrecursionlimit(20_000)
    threading.stack_size(128 * 1024 * 1024)

    def work():
        try:
            box.append(Engine(project, log).run(progress))
        except BaseException as e:
            box.append(e)
    t = threading.Thread(target=work)
    t.start()
    t.join()
    threading.stack_size(0)
    if isinstance(box[0], BaseException):
        raise box[0]
    return box[0]
