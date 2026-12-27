"""Kết luận tĩnh cho từng phát hiện: đã xác minh, an toàn, hoặc chưa đủ căn cứ. Không cần AI."""
import hashlib
import re
from dataclasses import dataclass, field

from ..index.tables import STRONG, snake
from ..scan import authz, catalog, secret_rules
from ..scan.engine import Engine, Obs
from ..scan.secret_rules import is_test, redact

FINAL = {"confirmed": "confirmed", "undetermined": "needs_review", "safe": "false_positive"}
_DOWN = {"critical": "high", "high": "medium", "medium": "low", "low": "low"}


@dataclass
class Finding:
    rule: str
    rel: str
    line: int
    end_line: int
    qual: str
    verdict: str                    # confirmed, undetermined, safe
    reason: str
    severity: str = ""
    steps: list = field(default_factory=list)   # (vai trò, file, dòng, ghi chú)
    proof: dict = field(default_factory=dict)
    route: object = None
    detectors: list = field(default_factory=lambda: ["builtin"])
    fingerprint: str = ""
    obs: Obs | None = None          # quan sát đã dùng để kết luận, khuôn vá cần tới
    secret: object = None

    @property
    def place(self) -> str:
        """Tên hàm bỏ số dòng: hàm ẩn danh được đặt tên theo dòng, mà dòng thì đổi khi thêm mã phía trên."""
        return re.sub(r"@\d+", "@", self.qual)

    @property
    def title(self) -> str:
        return catalog.RULES[self.rule]["title"]


def judge(engine: Engine) -> list[Finding]:
    return seal(engine.p, _flows(engine) + _flags(engine) + _authn(engine) + _secrets(engine))


def seal(p, out: list[Finding], prefix="") -> list[Finding]:
    """Gắn mức độ và dấu vân tay để nhận ra cùng một phát hiện ở lần quét sau."""
    seen: dict[str, int] = {}
    for f in sorted(out, key=lambda f: (f.rel, f.line, f.rule)):
        f.severity = _severity(f)
        code = "\n".join(p.files[f.rel].lines[f.line - 1:f.end_line])
        base = prefix + "|".join((f.rule, f.rel, f.place, re.sub(r"\s+", "", redact(code))))
        n = seen[base] = seen.get(base, 0) + 1
        f.fingerprint = hashlib.sha256(f"{base}|{n}".encode("utf-8", "surrogatepass")).hexdigest()[:24]
    return out


def _severity(f: Finding) -> str:
    rule = catalog.RULES[f.rule]
    sev = rule["severity"]
    if is_test(f.rel) and f.rule != "secret":
        return "low"
    if rule.get("login_lowers") and f.obs is not None and f.route is not None and (f.route.auth or f.obs.auth):
        sev = _DOWN[sev]
    return sev


# ---- luồng dữ liệu ----
def _flows(engine: Engine) -> list[Finding]:
    groups: dict[tuple, list[Obs]] = {}
    for o in engine.observations():
        groups.setdefault((o.rule, o.rel, o.line), []).append(o)
    routes = {r.id: r for r in engine.routes}
    out = []
    order = {"confirmed": 0, "undetermined": 1, "safe": 2}
    for (rule, rel, line), group in groups.items():
        judged = [(*verdict_of(o, routes), o) for o in group]
        judged.sort(key=lambda j: order[j[0]])
        verdict, reason, taint, proof, o = judged[0]
        worst = [j for j in judged if j[0] == verdict]
        near = [routes[i] for j in worst for i in j[4].routes if i in routes]
        route = next((r for r in near if not r.auth), near[0] if near else None)
        f = Finding(rule, rel, line, o.end_line, o.qual, verdict, reason, route=route, obs=o)
        f.steps = steps_of(o, taint, proof)
        f.proof = {"what": o.what, "sources": sorted({t.src.label for t in o.taints}),
                   "unknown": sorted({u for t in o.taints for u in t.unknown}), "places": len(group)}
        if proof:
            f.proof |= {"kind": proof.kind, "file": proof.rel, "line": proof.line}
        out.append(f)
    return out


def verdict_of(o: Obs, routes: dict):
    """(nhãn, lý do, nguồn đại diện, lớp bảo vệ)"""
    if o.query is not None:
        return _ownership(o, routes)
    remote = [t for t in o.taints if t.src.cat == "remote"]
    bad = [t for t in remote if t.proof(o.rule) is None]
    for t in bad:
        if not t.unknown and not t.weak:
            return "confirmed", f"{t.src.label} do người dùng gửi đi tới {o.what} mà không qua lớp bảo vệ nào phù hợp.", t, None
    if bad:
        t = bad[0]
        if t.weak:
            return "undetermined", f"{t.src.label} đi tới {o.what}, nhưng {t.weak}.", t, None
        names = ", ".join(f"{u}()" for u in t.unknown[:3])
        return "undetermined", f"{t.src.label} đi tới {o.what} sau khi qua {names}. Phần mềm chưa đọc được nội dung hàm này.", t, None
    local = [t for t in o.taints if t.src.cat == "local" and t.proof(o.rule) is None]
    if local:
        t = local[0]
        return "undetermined", (f"{t.src.label} do người chạy chương trình trên máy nhập vào, rồi đi tới {o.what}. "
                                "Chỉ nguy hiểm nếu người khác cũng điều khiển được giá trị này."), t, None
    if o.opaque and catalog.RULES[o.rule].get("dynamic"):
        return "undetermined", f"{o.what} nhận giá trị không cố định ({o.opaque}) mà phần mềm chưa lần ra được nguồn gốc.", None, None
    if o.taints:
        t = o.taints[0]
        p = t.proof(o.rule)
        return "safe", f"{t.src.label} đi tới {o.what}, nhưng {catalog.PROTECTIONS[p.kind]} tại {p.rel}:{p.line}.", t, p
    from ..scan.values import Proof
    p = Proof("constant", *o.composed) if o.composed else Proof("constant", o.rel, o.line)
    return "safe", f"Chuỗi đưa vào {o.what} {catalog.PROTECTIONS['constant']} tại {p.rel}:{p.line}. Dữ liệu của người dùng không nằm trong chuỗi này.", None, p


def _ownership(o: Obs, routes: dict):
    q, t = o.query, o.taints[0]
    where = f"bảng {q.table} có cột {q.owner_col} ({q.table_file}:{q.table_line})"
    if q.proof:
        return "safe", (f"{t.src.label} được dùng để lấy bản ghi trong {where}, và {catalog.PROTECTIONS['ownership_check']} "
                        f"tại {q.proof.rel}:{q.proof.line}."), t, q.proof
    if q.unsure:
        return "undetermined", f"{t.src.label} được dùng để lấy bản ghi, {where}; {q.unsure}.", t, None
    near = [routes[i] for i in o.routes if i in routes]
    if any(r.admin for r in near):
        return "undetermined", f"{t.src.label} lấy bản ghi trong {where} mà không lọc theo chủ sở hữu, nhưng endpoint chỉ dành cho người quản trị.", t, None
    if snake(q.owner_col) not in STRONG:
        return "undetermined", f"{t.src.label} lấy bản ghi trong {where} mà không lọc theo cột đó. Có thể bản ghi này vốn công khai.", t, None
    if near and not any(r.auth for r in near) and not o.auth and not q.verb == "update":
        if not any(r.auth for r in routes.values()):
            return "undetermined", f"{t.src.label} lấy bản ghi trong {where}, nhưng dự án chưa có cơ chế đăng nhập nào để so chủ sở hữu.", t, None
    return "confirmed", f"{t.src.label} được dùng để lấy bản ghi, {where}, nhưng không điều kiện nào gắn cột đó với người đang đăng nhập.", t, None


def steps_of(o: Obs, taint, proof) -> list:
    out = []
    if taint:
        for s in taint.steps:
            role = "source" if not out else "propagation"
            note = f"{taint.src.label}: dữ liệu do {'người dùng gửi' if taint.src.cat == 'remote' else 'người chạy chương trình nhập'}" if not out else s.note
            out.append((role, s.rel, s.line, note))
    if proof:
        i = next((i for i, s in enumerate(out) if s[1] == proof.rel and s[2] == proof.line and s[0] != "source"), None)
        step = ("guard", proof.rel, proof.line, catalog.PROTECTIONS[proof.kind])
        if i is None:
            out.append(step)
        else:
            out[i] = step
    if (o.rel, o.line) == (out[-1][1:3] if out else None) and out[-1][0] == "propagation":
        out.pop()
    out.append(("sink", o.rel, o.line, f"điểm nhạy cảm: {o.what}"))
    return out


# ---- các luật không cần theo dữ liệu ----
def _flags(engine: Engine) -> list[Finding]:
    return [Finding(x.rule, x.rel, x.line, x.end_line, x.qual, "confirmed" if x.sure else "undetermined", x.reason,
                    steps=[("sink", x.rel, x.line, catalog.RULES[x.rule]["title"])]) for x in engine.flags.values()]


def _authn(engine: Engine) -> list[Finding]:
    out = []
    for m in authz.scan(engine):
        r = m.route
        w = next((w for w in r.writes if not w[2]), r.writes[0])
        rel = r.src or r.rel        # chỗ cần thêm lớp bảo vệ là chỗ đăng ký đường dẫn, có thể khác file với hàm xử lý
        qual = r.qual if rel == r.rel else _func_at(engine.p.files[rel], r.line)
        out.append(Finding("authn", rel, r.line, r.line, qual, "confirmed" if m.sure else "undetermined", m.reason, route=r,
                           steps=[("source", rel, r.line, f"endpoint {r.method} {r.path}, không có bước kiểm đăng nhập"),
                                  ("sink", w[0], w[1], "ghi dữ liệu")]))
    return out


def _secrets(engine: Engine) -> list[Finding]:
    out = []
    for s in secret_rules.scan(engine.p):
        qual = _func_at(engine.p.files[s.rel], s.line)
        out.append(Finding("secret", s.rel, s.line, s.line, qual, "confirmed" if s.sure else "undetermined", f"{s.reason} Giá trị: {s.masked}.",
                           steps=[("sink", s.rel, s.line, s.kind)], proof={"what": s.name or s.kind}, secret=s))
    return out


def _func_at(f, line: int) -> str:
    if not f.module:
        return ""
    inside = [fn for fn in f.module.funcs.values() if fn.line <= line <= fn.end_line]
    return min(inside, key=lambda fn: fn.end_line - fn.line).qual if inside else ""
