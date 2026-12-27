"""Endpoint ghi dữ liệu mà không kiểm tra đăng nhập."""
import re
from dataclasses import dataclass

_PUBLIC = re.compile(r"log-?_?in|sign-?_?in|sign-?_?up|regist|webhook|callback|forgot|reset|verify|confirm|refresh|oauth|contact|subscribe|"
                     r"newsletter|health|csrf|logout|activate|dang-?ky|dang-?nhap", re.I)


@dataclass(slots=True)
class Missing:
    route: object
    line: int
    sure: bool
    reason: str


def has_login(engine) -> bool:
    """Dự án có cơ chế đăng nhập nào không."""
    return any(r.auth or any(w[2] for w in r.writes) for r in engine.routes)


def scan(engine) -> list[Missing]:
    login = has_login(engine)
    guarded_writes = [r for r in engine.routes if r.writes and (r.auth or all(w[2] for w in r.writes))]
    out, open_routes = [], []
    for r in engine.routes:
        if not r.writes or r.auth or all(w[2] for w in r.writes) or _PUBLIC.search(f"{r.path} {r.qual}"):
            continue
        open_routes.append(r)
        if guarded_writes:
            other = guarded_writes[0]
            how = f" ({other.auth['name']})" if other.auth else ""
            out.append(Missing(r, r.line, True, f"Endpoint {r.method} {r.path} ghi dữ liệu nhưng không kiểm đăng nhập, trong khi "
                                                f"{other.method} {other.path} có kiểm{how}."))
        elif login:
            out.append(Missing(r, r.line, False, f"Endpoint {r.method} {r.path} ghi dữ liệu và không kiểm đăng nhập. Dự án có cơ chế đăng "
                                                 "nhập nhưng chưa endpoint ghi nào dùng, nên có thể đây là chủ ý."))
    if open_routes and not login:       # cả dự án không có đăng nhập: một ghi chú là đủ, không báo từng endpoint
        r = open_routes[0]
        out = [Missing(r, r.line, False, f"Có {len(open_routes)} endpoint ghi dữ liệu mà dự án không có bước kiểm đăng nhập nào, ví dụ "
                                         f"{r.method} {r.path}. Nếu việc này do lớp khác lo (gateway, proxy) thì bỏ qua được.")]
    return out
