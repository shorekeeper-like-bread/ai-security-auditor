"""Tìm khóa bí mật viết thẳng trong mã và file cấu hình. Giá trị thật không bao giờ rời khỏi module này."""
import math
import re
from dataclasses import dataclass

from ..index import ir
from ..intake.walker import is_env_file

# định dạng khóa có tiền tố riêng của nhà cung cấp: chắc chắn là khóa, ở đâu cũng báo
FORMATS = [(name, re.compile(rx)) for name, rx in (
    ("khóa AWS", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("token GitHub", r"\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{60,}\b"),
    ("token GitLab", r"\bglpat-[A-Za-z0-9_-]{20,}\b"),
    ("token Slack", r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
    ("khóa Stripe", r"\b[sr]k_live_[A-Za-z0-9]{16,}\b"),
    ("khóa Google", r"\bAIza[0-9A-Za-z_-]{35}\b"),
    ("khóa Anthropic", r"\bsk-ant-[A-Za-z0-9_-]{24,}\b"),
    ("khóa OpenAI", r"\bsk-(?:proj-)?[A-Za-z0-9_-]{40,}\b"),
    ("khóa SendGrid", r"\bSG\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{30,}\b"),
    ("token npm", r"\bnpm_[A-Za-z0-9]{36}\b"),
    ("khóa riêng tư", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY"),
)]
_URL = re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s:/@'\"{}$<>]+:([^\s@/'\"{}$<>]{3,})@(?!localhost|127\.0\.0\.1)[\w.-]+", re.I)
_NAME = re.compile(r"(api_?key|secret|passw(or)?d|passwd|pwd|token|private_?key|access_?key|auth_?key|encryption_?key|client_?secret|"
                   r"credential|signing_?key|mat_?khau|khoa_?bi_?mat)", re.I)
_NOT_NAME = re.compile(r"(url|uri|path|file|name|field|header|label|placeholder|message|error|text|title|regex|pattern|length|min|max|"
                       r"expire|expiry|expires|ttl|type|column|param|prefix|suffix|hint|id|hash|salt_rounds|algorithm|endpoint|count|enabled)$", re.I)
_PLACE = re.compile(r"^(change[_-]?me|your[_-]|xxx|\*+$|<.*>$|\.\.\.|todo|example|sample|dummy|fake|test|none|null|undefined|placeholder|"
                    r"insert|replace|secret$|password$|token$|api[_-]?key$|\$\{|\{\{|%\(|process\.env|os\.environ|env\()", re.I)
_TEST = re.compile(r"(^|/)(tests?|__tests__|spec|specs|fixtures?|mocks?|examples?|samples?|codefix(?:es)?|docs?|demos?|locales?|i18n)(/|$)|(^|/)test_[^/]*$|"
                   r"\.(test|spec)\.\w+$|(^|/)conftest\.py$", re.I)
_LINE = re.compile(r"""^\s*(?:export\s+|-\s+)?["']?([\w.-]+)["']?\s*[:=]\s*["']?([^"'#\s,]{6,})["']?\s*,?\s*(?:#.*)?$""")


@dataclass(slots=True)
class Secret:
    rel: str
    line: int
    name: str       # tên biến
    kind: str
    masked: str
    sure: bool
    reason: str
    span: tuple[int, int] | None = None     # khoảng byte của hằng trong file, để khuôn vá thay đúng chỗ


def is_test(rel: str) -> bool:
    return bool(_TEST.search(rel))


def mask(value: str) -> str:
    return f"{value[:3]}{'•' * 6} ({len(value)} ký tự)" if len(value) > 8 else "•" * 6


def entropy(s: str) -> float:
    return -sum(n / len(s) * math.log2(n / len(s)) for n in (s.count(c) for c in set(s)))


def redact(text: str) -> str:
    """Che khóa, mật khẩu, chuỗi kết nối trước khi đoạn mã rời khỏi chương trình: gửi AI, ghi báo cáo, ghi nhật ký."""
    for _, rx in FORMATS:
        text = rx.sub(lambda m: mask(m.group(0)), text)
    text = _URL.sub(lambda m: m.group(0).replace(m.group(1), "••••••"), text)
    return _ASSIGNED.sub(lambda m: m.group(0) if _harmless(m.group("name"), m.group("value"))
                         else m.group(0).replace(m.group("value"), mask(m.group("value"))), text)


_ASSIGNED = re.compile(r"""(?P<name>[\w.-]*(?:api_?key|secret|passw(?:or)?d|passwd|pwd|token|private_?key|access_?key|auth_?key|credential|"""
                       r"""signing_?key|encryption_?key|mat_?khau)[\w-]*)["']?\]?\s*(?::\s*[\w.\[\]| ]+)?\s*(?:=|:|=>|,)\s*[rbuf]?["'`](?P<value>[^"'`\n]{6,})["'`]""", re.I)


def _harmless(name: str, value: str) -> bool:
    last = re.split(r"[.\s]", name)[-1]
    return bool(_NOT_NAME.search(last) or _PLACE.search(value) or " " in value.strip() or value.startswith(("http://", "https://", "/", "./", "@"))
                or re.fullmatch(r"[a-z]+([_.:-][a-z]+)*", value) or re.fullmatch(r"[A-Z]+(_[A-Z]+)*", value) or len(set(value)) < 5
                or re.fullmatch(r"\\*[A-Z]\w*(\\+[A-Z]\w*)+", value))        # tên lớp PHP có không gian tên


def _strong(name: str, value: str) -> bool:
    if len(value) >= 12 and entropy(value) >= 3.0 and re.search(r"\d", value) and re.search(r"[A-Za-z]", value):
        return True
    return bool(re.search(r"passw|pwd|passwd|mat_?khau", name, re.I)) and bool(re.search(r"[\d\W]", value))


def scan(project) -> list[Secret]:
    out: dict[tuple[str, int], Secret] = {}
    for f in project.files.values():
        if f.lang is None and (f.rel.endswith(("package-lock.json", "tsconfig.json", ".sql", ".prisma")) or "lock" in f.rel.rsplit("/", 1)[-1]):
            continue
        env = is_env_file(f.rel.rsplit("/", 1)[-1])
        for no, line in enumerate(f.lines, 1):
            for kind, rx in FORMATS:
                m = rx.search(line)
                if m and not re.search(r"EXAMPLE|xxxx", m.group(0), re.I):
                    out.setdefault((f.rel, no), Secret(f.rel, no, "", kind, mask(m.group(0)), True, f"Dòng này chứa {kind} đúng định dạng thật."))
            m = _URL.search(line)
            if m and not is_test(f.rel) and not _PLACE.search(m.group(1)) and not re.search(r"\b(user|username|root|postgres):(pass|password|user)@", line):
                out.setdefault((f.rel, no), Secret(f.rel, no, "", "chuỗi kết nối", mask(m.group(1)), True,
                                                   "Chuỗi kết nối có kèm mật khẩu."))
            if f.lang is None and not is_test(f.rel):
                m = _LINE.match(line)
                if m and _NAME.search(m.group(1)) and not _harmless(m.group(1), m.group(2)) and _strong(m.group(1), m.group(2)):
                    out.setdefault((f.rel, no), Secret(
                        f.rel, no, m.group(1), "khóa trong file cấu hình", mask(m.group(2)), True,
                        "File .env này không nằm trong .gitignore nên sẽ bị đưa vào kho mã." if env else "Giá trị bí mật nằm trong file cấu hình."))
        if f.module and not is_test(f.rel):
            _code(f, out)
    return list(out.values())


def _code(f, out) -> None:
    for fn in f.module.funcs.values():
        for n in ir.walk(fn.body):
            pairs = []
            if isinstance(n, ir.Assign):
                t = n.target
                pairs.append((t.id if isinstance(t, ir.Name) else t.name if isinstance(t, ir.Attr) else str(t.key.value) if isinstance(
                    t, ir.Index) and isinstance(t.key, ir.Const) else "", n.value))
            elif isinstance(n, ir.Map):
                pairs += [(k, v) for k, v in n.items if isinstance(k, str)]
            elif isinstance(n, ir.Call):
                pairs += list(n.kwargs.items())
            for name, v in pairs:
                _check(f, name, v, out)
    for c in f.module.classes.values():
        for name, v in c.attrs.items():
            _check(f, name, v, out)


def _check(f, name, v, out) -> None:
    sure = True
    if isinstance(v, ir.Bool) and v.op == "or":         # process.env.KEY || "giá trị thật"
        v = v.items[-1]
    elif isinstance(v, ir.Call) and len(v.args) == 2 and isinstance(v.func, ir.Attr) and v.func.name in ("getenv", "get"):
        v, sure = v.args[1], False
    if not isinstance(v, ir.Const) or not isinstance(v.value, str) or not _NAME.search(name):
        return
    if _harmless(name, v.value) or not _strong(name, v.value):
        return
    reason = (f"Biến {name} được gán thẳng một giá trị trông như khóa thật." if sure else
              f"{name} có giá trị mặc định viết trong mã, sẽ được dùng khi thiếu biến môi trường.")
    old = out.get((f.rel, v.line))
    if old is None or not old.name:
        out[f.rel, v.line] = Secret(f.rel, v.line, name, old.kind if old else "khóa viết thẳng trong mã", mask(v.value), sure or old is not None,
                                    old.reason if old else reason, (v.a, v.b))
