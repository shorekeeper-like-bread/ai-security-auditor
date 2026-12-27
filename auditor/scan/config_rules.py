"""Lỗi nằm ở tham số cấu hình: JWT không kiểm chữ ký, CORS mở kèm cookie, bật chế độ gỡ lỗi."""
import re
from dataclasses import dataclass

from .values import Val


@dataclass(slots=True)
class Flag:
    rule: str
    rel: str
    line: int
    end_line: int
    qual: str
    reason: str
    sure: bool = True


def _is(v: Val | None, value) -> bool:
    return v is not None and v.is_const and v.const is value


class ConfigRules:
    def flag(self, rule, n, fr, reason, sure=True) -> None:
        self.flags[rule, fr.rel, n.line] = Flag(rule, fr.rel, n.line, self.end_line(fr.rel, n), fr.fn.qual, reason, sure)

    def config_call(self, path, obj, name, args, kwargs, n, s, fr) -> None:
        opts = {**((args[-1].fields or {}) if args else {}), **kwargs}
        if path in ("jwt.decode", "jose.jwt.decode"):
            inner = {**(opts.get("options").fields or {})} if opts.get("options") is not None else {}
            if _is(opts.get("verify"), False) or _is(inner.get("verify_signature"), False):
                self.flag("jwt", n, fr, "Lệnh giải mã JWT tắt hẳn bước kiểm chữ ký.")
        elif path == "jsonwebtoken.decode":
            self.flag("jwt", n, fr, "jwt.decode() chỉ đọc nội dung token, không kiểm chữ ký. Nếu kết quả được dùng để biết ai "
                      "đang đăng nhập thì đây là lỗi.", sure=False)
        algs = opts.get("algorithms") or opts.get("algorithm")
        if algs is not None and ("jwt" in path or "jsonwebtoken" in path or "jose" in path):
            values = [x.const for x in (algs.items or [algs])]
            if any(isinstance(x, str) and x.lower() == "none" for x in values):
                self.flag("jwt", n, fr, "Danh sách thuật toán chấp nhận \"none\", tức là token không cần chữ ký.")
        if name in ("run", "run_debug") and _is(kwargs.get("debug"), True) and (path.startswith("flask.") or "app" in self.p.line(fr.rel, n.line)):
            self.flag("debug", n, fr, "Ứng dụng luôn chạy với debug=True.")
        self._cors(path, opts, args, n, fr)

    def _cors(self, path, opts, args, n, fr) -> None:
        def wide(v: Val | None) -> bool:
            return v is not None and (v.const == "*" or any(x.const == "*" for x in v.items or ()))
        if path == "flask_cors.CORS" and _is(opts.get("supports_credentials"), True):
            if opts.get("origins") is None and opts.get("resources") is None or wide(opts.get("origins")):
                self.flag("cors", n, fr, "CORS cho mọi trang gọi vào và gửi kèm cookie.")
        elif path.endswith(".add_middleware") and args and (args[0].path or "").endswith("CORSMiddleware"):
            if wide(opts.get("allow_origins")) and _is(opts.get("allow_credentials"), True):
                self.flag("cors", n, fr, "CORSMiddleware cho mọi nguồn gốc và cho gửi kèm cookie.")
        elif path == "cors" and _is(opts.get("credentials"), True) and _is(opts.get("origin"), True):
            self.flag("cors", n, fr, "origin: true phản hồi lại mọi nguồn gốc, lại cho gửi kèm cookie.")

    def config_assign(self, obj: Val, name: str, v: Val, n, fr) -> None:
        path = obj.path or ""
        if _is(v, True) and (name == "debug" and path.startswith("flask.Flask()") or name == "DEBUG" and path.endswith(".config")):
            self.flag("debug", n, fr, "Chế độ gỡ lỗi được bật cứng trong mã.")

    def django_debug(self) -> None:
        for f in self.p.code:
            if f.lang == "python" and re.search(r"settings[^/]*\.py$|settings/[^/]+\.py$", f.rel):
                v = self.module_state(f.rel).vars.get("DEBUG")
                if _is(v, True) and v.at and v.at[0] == f.rel:
                    dev = bool(re.search(r"dev|local|test", f.rel, re.I))
                    fr = self._outer_frame(f.rel)
                    node = next(x for x in f.module.funcs["<module>"].body if x.line == v.at[1])
                    self.flag("debug", node, fr, "DEBUG = True trong file cấu hình Django.", sure=not dev)
