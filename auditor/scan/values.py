"""Giá trị trừu tượng mà bộ phân tích mang theo khi đi qua mã: dữ liệu đến từ đâu, đã qua lớp bảo vệ nào."""
import itertools
import re
from dataclasses import dataclass, field
from re import _constants as rc
from re import _parser as rp

_ids = itertools.count(1)
MISSING = object()
MAX_STEPS = 14
MAX_TAINTS = 12


@dataclass(frozen=True, slots=True)
class Step:
    rel: str
    line: int
    note: str = ""
    role: str = "propagation"


@dataclass(frozen=True, slots=True)
class Source:
    cat: str        # remote: người ngoài gửi vào, local: người chạy lệnh trên máy
    rel: str
    line: int
    label: str
    seg: bool = False   # một đoạn của địa chỉ, khung web không cho chứa dấu /


@dataclass(frozen=True, slots=True)
class Proof:
    kind: str
    rel: str
    line: int
    note: str = ""


@dataclass(frozen=True, slots=True)
class Taint:
    src: Source
    steps: tuple[Step, ...]
    clean: tuple[tuple[str, Proof], ...] = ()
    unknown: tuple[str, ...] = ()       # hàm đã đi qua mà chưa đọc được
    weak: str = ""                      # lý do chưa đủ chắc chắn để kết luận
    gone: frozenset[str] = frozenset()  # ký tự chắc chắn không còn trong giá trị

    def proof(self, rule: str) -> Proof | None:
        return next((p for r, p in self.clean if r == rule), None)

    def replace(self, **kw) -> "Taint":
        old = {k: getattr(self, k) for k in ("src", "steps", "clean", "unknown", "weak", "gone")}
        return Taint(**{**old, **kw})

    def step(self, rel, line, note="") -> "Taint":
        last = self.steps[-1]
        if (last.rel, last.line) == (rel, line) or len(self.steps) >= MAX_STEPS:
            return self
        return self.replace(steps=(*self.steps, Step(rel, line, note)))

    @property
    def key(self):
        return self.src, tuple(r for r, _ in self.clean), self.unknown, self.weak


class Val:
    """vid giữ nguyên khi giá trị chỉ được biết rõ hơn, nên các biến cùng trỏ một giá trị được cập nhật cùng nhau."""
    __slots__ = ("vid", "taints", "const", "path", "ref", "items", "elem", "fields", "ident", "parts", "opaque", "composed",
                 "rows", "owner", "norm", "cond", "memo", "keyed", "at", "args")

    def __init__(self, *, taints=(), const=MISSING, path=None, ref=None, items=None, elem=None, fields=None, ident=False,
                 parts=None, opaque="", composed=None, rows=None, owner=None, norm=False, cond=None, keyed=False, at=None,
                 args=None, vid=None):
        self.vid = vid or next(_ids)
        self.taints, self.const, self.path, self.ref = tuple(taints), const, path, ref
        self.items, self.elem, self.fields, self.ident = items, elem, fields, ident
        self.parts = parts          # [chuỗi | Val] khi giá trị là chuỗi ghép
        self.opaque = opaque        # mô tả khi không biết giá trị đến từ đâu
        self.composed = composed    # (rel, line) nơi một biến được chèn vào chuỗi
        self.rows = rows            # truy vấn đã tạo ra bản ghi này
        self.owner = owner          # truy vấn mà cột chủ sở hữu này thuộc về
        self.norm = norm            # đường dẫn đã được đưa về dạng tuyệt đối
        self.cond = cond            # điều suy ra được khi giá trị đúng hoặc sai
        self.keyed = keyed          # nguồn dạng bảng: đọc từng khóa mới là một nguồn riêng
        self.at, self.args, self.memo = at, args, None

    def copy(self, **kw) -> "Val":
        old = {k: getattr(self, k) for k in self.__slots__ if k != "memo"}
        return Val(**{**old, **kw})

    @property
    def is_const(self) -> bool:
        return self.const is not MISSING

    @property
    def text(self) -> str | None:
        """Phần chữ cố định, chỗ chèn giá trị khác thay bằng \\0."""
        if isinstance(self.const, str):
            return self.const
        if self.parts is not None:
            return "".join(p if isinstance(p, str) else "\0" for p in self.parts)
        return None

    def cleaned(self, rules, proof: Proof) -> "Val":
        out = []
        for t in self.taints:
            have = {r for r, _ in t.clean}
            out.append(t.replace(clean=(*t.clean, *((r, proof) for r in rules if r not in have))))
        return self.copy(taints=out)

    def doubt(self, unknown="", weak="") -> "Val":
        return self.copy(taints=[t.replace(unknown=t.unknown if not unknown or unknown in t.unknown else (*t.unknown, unknown),
                                           weak=t.weak or weak) for t in self.taints])

    def stepped(self, rel, line, note="") -> "Val":
        if not self.taints or all((t.steps[-1].rel, t.steps[-1].line) == (rel, line) for t in self.taints):
            return self
        return self.copy(taints=[t.step(rel, line, note) for t in self.taints])


NOTHING = Val(const=None)


def merge_taints(*groups) -> tuple[Taint, ...]:
    out, seen = [], set()
    for g in groups:
        for t in g:
            if t.key not in seen and len(out) < MAX_TAINTS:
                seen.add(t.key)
                out.append(t)
    return tuple(out)


def _either(a, b):
    return a if a == b else a if b is None else b if a is None else None


def join(a: Val | None, b: Val | None) -> Val:
    """Giá trị sau khi hai nhánh gặp nhau: giữ mọi khả năng xấu, chỉ giữ điều tốt có ở cả hai nhánh."""
    if a is None or b is None or a is b:
        return a or b
    if a.is_const and a.const is None and not b.is_const:
        return b
    if b.is_const and b.const is None and not a.is_const:
        return a
    same = a.is_const and b.is_const and type(a.const) is type(b.const) and a.const == b.const
    items = elem = None
    if a.items is not None and b.items is not None and len(a.items) == len(b.items):
        items = [join(x, y) for x, y in zip(a.items, b.items)]
    elif a.items is not None or b.items is not None or a.elem or b.elem:
        for x in (*(a.items or ()), *(b.items or ()), a.elem, b.elem):
            elem = join(elem, x)
    fields = None
    if a.fields is not None or b.fields is not None:
        fa, fb = a.fields or {}, b.fields or {}
        fields = {k: join(fa.get(k), fb.get(k)) for k in {**fa, **fb}}
    pa, pb = (x.parts or ([x.const] if isinstance(x.const, str) else None) for x in (a, b))
    parts = max((p for p in (pa, pb) if p), key=lambda p: sum(len(x) if isinstance(x, str) else 9 for x in p), default=None)
    return Val(taints=merge_taints(a.taints, b.taints), const=a.const if same else MISSING, path=_either(a.path, b.path),
               ref=_either(a.ref, b.ref), items=items, elem=elem, fields=fields, ident=a.ident and b.ident, parts=parts,
               opaque=a.opaque or b.opaque, composed=a.composed or b.composed, rows=a.rows or b.rows,
               owner=a.owner or b.owner, norm=a.norm and b.norm, keyed=a.keyed and b.keyed, at=a.at or b.at,
               vid=a.vid if a.vid == b.vid else None)


@dataclass(slots=True)
class State:
    """Những gì biết được tại một điểm trong hàm."""
    vars: dict[str, Val] = field(default_factory=dict)
    heap: dict[tuple[int, str], Val] = field(default_factory=dict)      # (vid của đối tượng, thuộc tính)
    facts: dict[int, Val] = field(default_factory=dict)                 # vid -> giá trị đã biết rõ hơn
    owned: dict[str, Proof] = field(default_factory=dict)               # bảng đã kiểm quyền sở hữu
    auth: Proof | None = None
    ctype: str = ""
    dead_end: bool = False      # vừa gọi một hàm không bao giờ trả về, như abort()

    def fork(self) -> "State":
        return State(dict(self.vars), dict(self.heap), dict(self.facts), dict(self.owned), self.auth, self.ctype)

    def see(self, v: Val) -> Val:
        return self.facts.get(v.vid, v)


def merge(states) -> State | None:
    states = [s for s in states if s is not None]
    if not states:
        return None
    out = states[0]
    for s in states[1:]:
        out = _merge2(out, s)
    return out


def _merge2(a: State, b: State) -> State:
    out = State(auth=a.auth if b.auth else None, ctype=a.ctype if a.ctype == b.ctype else "")
    for key in a.facts.keys() & b.facts.keys():
        x, y = a.facts[key], b.facts[key]
        out.facts[key] = x if x is y else join(x, y).copy(vid=key)
    for mine, theirs, target in ((a.vars, b.vars, out.vars), (a.heap, b.heap, out.heap)):
        for k, v in mine.items():
            w = theirs.get(k)
            target[k] = v if w is None or w is v else v if w.vid == v.vid and v.vid in out.facts else join(a.see(v), b.see(w))
        for k, w in theirs.items():
            if k not in mine:
                target[k] = w
    out.owned = {k: p for k, p in a.owned.items() if k in b.owned}
    return out


# ---- điều suy ra từ một phép kiểm ----
@dataclass(slots=True)
class Facts:
    vals: dict[int, Val] = field(default_factory=dict)
    auth: Proof | None = None
    owned: dict[str, Proof] = field(default_factory=dict)

    def both(self, o: "Facts") -> "Facts":
        vals = dict(self.vals)
        for k, v in o.vals.items():
            vals[k] = _stack(vals[k], v) if k in vals else v
        return Facts(vals, self.auth or o.auth, {**self.owned, **o.owned})

    def common(self, o: "Facts") -> "Facts":
        return Facts({k: join(v, o.vals[k]).copy(vid=k) for k, v in self.vals.items() if k in o.vals},
                     self.auth if o.auth else None, {k: p for k, p in self.owned.items() if k in o.owned})

    def apply(self, s: State) -> State:
        for k, v in self.vals.items():
            s.facts[k] = _stack(s.facts[k], v) if k in s.facts else v
        s.auth = s.auth or self.auth
        s.owned.update(self.owned)
        return s


def _stack(a: Val, b: Val) -> Val:
    """Hai phép kiểm nối nhau trên cùng giá trị: cộng dồn mọi lớp bảo vệ."""
    extra = {t.src: t for t in b.taints}
    out = []
    for t in a.taints:
        o = extra.get(t.src)
        if o:
            have = {r for r, _ in t.clean}
            t = t.replace(clean=(*t.clean, *(c for c in o.clean if c[0] not in have)), gone=t.gone | o.gone,
                          unknown=tuple(dict.fromkeys((*t.unknown, *o.unknown))), weak=t.weak or o.weak)
        out.append(t)
    return a.copy(taints=out)


# ---- ký tự nguy hiểm theo từng loại lỗi, dùng để chấm một biểu thức chính quy ----
DANGER = {
    "sqli": "'\"\\;()=` \t\n",
    "cmdi": ";&|`$()<>\n '\"\\*?~!#{}[]",
    "eval": "()[]{}'\"\\;=` \n",
    "path": "/\\:",
    "xss": "<>\"'",
}
_CATEGORY = {rc.CATEGORY_DIGIT: r"\d", rc.CATEGORY_NOT_DIGIT: r"\D", rc.CATEGORY_SPACE: r"\s", rc.CATEGORY_NOT_SPACE: r"\S",
             rc.CATEGORY_WORD: r"\w", rc.CATEGORY_NOT_WORD: r"\W"}


def _allows(items, ch: str) -> bool:
    for op, av in items:
        if op is rc.LITERAL and av == ord(ch) or op is rc.NOT_LITERAL and av != ord(ch) or op is rc.ANY and ch != "\n":
            return True
        if op is rc.IN:
            hit = any((o is rc.LITERAL and a == ord(ch)) or (o is rc.RANGE and a[0] <= ord(ch) <= a[1])
                      or (o is rc.CATEGORY and re.match(_CATEGORY[a], ch)) for o, a in av)
            if hit != (av[0][0] is rc.NEGATE):
                return True
        if op is rc.CATEGORY and re.match(_CATEGORY[av], ch):
            return True
        if op in (rc.MAX_REPEAT, rc.MIN_REPEAT, rc.POSSESSIVE_REPEAT) and _allows(av[2], ch):
            return True
        if op is rc.SUBPATTERN and _allows(av[3], ch) or op is rc.ATOMIC_GROUP and _allows(av, ch):
            return True
        if op is rc.BRANCH and any(_allows(b, ch) for b in av[1]):
            return True
    return False


def _parse(pattern: str):
    try:
        return rp.parse(re.sub(r"\(\?<(\w+)>", r"(?P<\1>", pattern).replace(r"\/", "/"))
    except (re.error, OverflowError, RecursionError):
        return None


def pattern_guards(pattern: str, full: bool = False, start: bool = False) -> frozenset[str] | None:
    """Các loại lỗi mà một phép so khớp toàn chuỗi chặn được. None: mẫu không bao trọn chuỗi hoặc không đọc được."""
    tree = _parse(pattern)
    if tree is None:
        return None
    items = list(tree)
    anchored_start = full or start or bool(items) and items[0][0] is rc.AT and items[0][1] in (rc.AT_BEGINNING, rc.AT_BEGINNING_STRING)
    anchored_end = full or bool(items) and items[-1][0] is rc.AT and items[-1][1] in (rc.AT_END, rc.AT_END_STRING)
    if not (anchored_start and anchored_end):
        return None
    return frozenset(r for r, bad in DANGER.items() if not any(_allows(items, c) for c in bad))


def pattern_removes(pattern: str) -> frozenset[str]:
    """Các ký tự nguy hiểm mà re.sub / replace(/.../g) xóa hết khi mẫu là một lớp ký tự đơn."""
    tree = _parse(pattern)
    items = list(tree) if tree is not None else []
    if len(items) == 1 and items[0][0] in (rc.MAX_REPEAT, rc.MIN_REPEAT) and items[0][1][0] <= 1:
        items = list(items[0][1][2])
    if len(items) != 1 or items[0][0] not in (rc.IN, rc.LITERAL, rc.NOT_LITERAL, rc.ANY, rc.CATEGORY):
        return frozenset()
    return frozenset(c for c in set("".join(DANGER.values())) if _allows(items, c))


def rules_without(gone: frozenset[str]) -> list[str]:
    """Loại lỗi không còn xảy ra khi các ký tự này đã biến mất khỏi giá trị."""
    out = [r for r, bad in DANGER.items() if set(bad) <= gone]
    if "<" in gone and "xss" not in out:
        out.append("xss")
    return out
