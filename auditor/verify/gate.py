"""Cổng bằng chứng: chỉ nhận điều AI nói khi mã nguồn thật xác nhận được."""
import re
from dataclasses import dataclass, field

from ..scan.secret_rules import redact
from .context_pack import fits, func_at
from .tools import body_of, on_path

# Dấu vết tối thiểu phải có trong mã thì mới tin một loại lớp bảo vệ.
_EVIDENCE = {
    "bound_parameters": r"[?]|%s|\$\d|:\w+|@\w+|prepare|bind|parameteri[sz]e",
    "numeric_cast": r"\b(int|float|Number|parseInt|parseFloat|BigInt|Decimal|UUID|intval|Integer\.parseInt|Long\.parseLong|TryParse|isdigit|isnumeric|"
                    r"isdecimal|isInteger|is_numeric|ParseIntPipe)\b",
    "allow_list": r"\bin\b|\.includes\(|\.has\(|\.get\(|===?|!==?|fullmatch|\^.*\$|\\A|in_array|\.contains\(|\.Contains\(|\.equals\(|\[\w+\]|Enum|choices",
    "path_containment": r"startswith|startsWith|StartsWith|is_relative_to|relative_to|relative\(|commonpath|safe_join|secure_filename|basename|realpath",
    "output_escaping": r"escape|encode|sanitize|purify|htmlspecialchars|textContent|HtmlEncode|bleach|clean|&lt;",
    "argument_list": r"\[|execFile|spawn|ProcessBuilder|ArgumentList",
    "ownership_check": r"user|owner|account|customer|session|identity|principal",
    "auth_guard": r"auth|login|user|session|token|role|permission",
    "safe_loader": r"safe|Safe|json|JSON",
}
_STOPS = re.compile(r"\b(abort|raise|throw|return|redirect|exit|die|sys\.exit)\b")
_OUTSIDE = re.compile(r"request|\breq\b|params|query|body|form|input|argv|args|header|cookie|upload|\$_|Param|payload|message|event|socket", re.I)
_SUBSTRING = re.compile(r"""(['"])[^'"]*\1\s+(not\s+)?in\s+[\w.]+|[\w.]+\.(includes|indexOf|contains|Contains)\(\s*(['"])[^'"]*\4\s*\)""")
_TABLE = re.compile(r"(?:const\s+|let\s+|var\s+)?(\w+)\s*=\s*(?:new\s+Set\(|new\s+Map\(|set\(|frozenset\()?\s*[\[{(]")
_WS = re.compile(r"\s+")


@dataclass
class Checked:
    errors: list[str] = field(default_factory=list)     # lỗi trích dẫn: được gửi lại một lần
    protection: dict | None = None                      # lớp bảo vệ đã được mã xác nhận
    claimed: str = ""                                   # vì sao lớp bảo vệ AI nêu không được nhận
    unknown: list[str] = field(default_factory=list)
    source: bool = False                                # nguồn được mã xác nhận là từ bên ngoài
    path: list[dict] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.errors


def _norm(text: str) -> str:
    return _WS.sub("", re.sub(r"^\s*\d+\s*:\s", "", text)).rstrip(";,")


def cite(p, item: dict) -> dict | None:
    """Tìm đúng dòng được trích. Cho lệch tối đa 3 dòng nếu nội dung khớp, và sửa lại số dòng."""
    f = p.files.get(str(item.get("file", "")).strip().replace("\\", "/"))
    want = _norm(str(item.get("code", "")).split("\n")[0])
    if f is None or len(want) < 3:
        return None
    line = item.get("line") or 0
    for no in sorted(range(max(1, line - 3), min(len(f.lines), line + 3) + 1), key=lambda n: abs(n - line)):
        have = _norm(redact(f.lines[no - 1])[:400])
        if have and (want == have or len(want) >= 8 and want in have or len(have) >= 8 and have in want):
            return {**item, "file": f.rel, "line": no, "code": redact(f.lines[no - 1]).strip()[:400]}
    return None


def check(engine, f, answer: dict) -> Checked:
    p, out = engine.p, Checked()
    path = []
    for item in answer["path"]:
        hit = cite(p, item)
        if hit is None:
            out.errors.append(f"path: {item.get('file')}:{item.get('line')} does not contain that code")
        else:
            path.append(hit)
    out.path = path
    if answer["reaches_sink"] == "yes" and not out.errors:
        if not path or path[-1]["role"] != "sink" or (path[-1]["file"], path[-1]["line"]) not in {(f.rel, n) for n in range(f.line, f.end_line + 1)}:
            out.errors.append(f"path must end at the flagged sink {f.rel}:{f.line} with role sink")
        elif path[0]["role"] != "source":
            out.errors.append("path must start with role source")
    known = [s for s in f.steps if s[0] == "source"]
    if path and path[0]["role"] == "source":
        first = path[0]
        out.source = any((s[1], s[2]) == (first["file"], first["line"]) for s in known) or bool(_OUTSIDE.search(first["code"]))
        remote = f.obs is None or not f.obs.taints or any(t.src.cat == "remote" for t in f.obs.taints)
        out.source = out.source and remote
    prot = answer["protection"]
    if prot is not None:
        hit = cite(p, prot)
        if hit is None:
            out.errors.append(f"protection: {prot.get('file')}:{prot.get('line')} does not contain that code")
        else:
            out.claimed = refuse(engine, f, hit)
            out.protection = None if out.claimed else hit
    seen = set(f.proof.get("unknown") or [])
    out.unknown = sorted({u for u in (x.replace("()", "").split(".")[-1].strip() for x in answer["unknown_calls"]) if u in {s.split(".")[-1] for s in seen}})
    return out


def _looked_up(p, f, used) -> bool:
    """Có dòng tra bảng nằm ngay trên đường đi, hoặc kết quả tra được gán vào biến dùng ở điểm nhạy cảm."""
    sink = p.line(f.rel, f.line)
    for _, rel, line, _ in f.steps:
        if used.search(p.line(rel, line)):
            return True
    fn = func_at(p.files[f.rel], f.line)
    for no in range(fn.line, f.line) if fn else ():
        code = p.line(f.rel, no)
        name = re.match(r"\s*(?:const |let |var )?(\w+)\s*=[^=]", code)
        if name and used.search(code) and re.search(rf"\b{re.escape(name[1])}\b", sink):
            return True
    return False


def refuse(engine, f, prot: dict) -> str:
    """Lý do không nhận lớp bảo vệ mà AI nêu. Chuỗi rỗng là nhận."""
    p, kind = engine.p, prot["kind"]
    if kind not in fits(f.rule):
        return f"loại bảo vệ này không chặn được {f.title.lower()}"
    if not on_path(p, f.steps, prot["file"], prot["line"]) and not (f.route and any(
            (g["file"], g["line"]) == (prot["file"], prot["line"]) for g in f.route.guards)):
        return "dòng được nêu không nằm trên đường đi của dữ liệu"
    near = p.files[prot["file"]].lines[prot["line"] - 1:prot["line"] + 3]
    calls = re.findall(r"(\w+)\s*\(", prot["code"])
    bodies = "\n".join(body_of(p, c) for c in calls)
    text = prot["code"] + "\n" + bodies
    table = _TABLE.match(prot["code"]) if kind == "allow_list" else None
    if table:       # AI chỉ vào bảng giá trị cho phép: chấp nhận khi đường đi có tra bảng đó
        used = re.compile(rf"\b{re.escape(table[1])}\s*(\[|\.(get|has|includes)\()|\bin\s+{re.escape(table[1])}\b")
        return "" if _looked_up(p, f, used) else "bảng giá trị này không được dùng để kiểm dữ liệu trên đường đi"
    if not re.search(_EVIDENCE[kind], text):
        return "không thấy phép kiểm thật ở dòng này"
    if kind == "allow_list" and _SUBSTRING.search(prot["code"]) and not re.search(_EVIDENCE["allow_list"].split("|", 1)[1], _SUBSTRING.sub("", prot["code"])):
        return "chỉ kiểm giá trị có chứa một đoạn chữ, không phải bằng một giá trị cho phép"
    if f.obs is not None:
        weak = next((t.weak for t in f.obs.taints if t.weak), "")
        if weak and kind in ("allow_list", "path_containment", "output_escaping"):
            return f"phân tích tĩnh đã đọc phép kiểm này và thấy chưa đủ: {weak}"
        if kind == "bound_parameters" and f.obs.composed:
            return "câu lệnh vẫn được ghép từ biến, không phải tham số ràng buộc"
        if kind == "ownership_check" and f.obs.query is not None and f.obs.query.owner_col.split("_")[0].lower() not in text.lower():
            return f"không thấy điều kiện nào trên cột {f.obs.query.owner_col}"
    if kind in ("allow_list", "path_containment") and re.match(r"\s*(if|unless|assert)\b", prot["code"]):
        if not _STOPS.search("\n".join(near)) and "assert" not in prot["code"]:
            return "phép kiểm không dừng yêu cầu khi giá trị sai"
    return ""
