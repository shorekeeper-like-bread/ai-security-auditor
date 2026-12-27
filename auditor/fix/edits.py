"""Sửa đoạn mã: thay đoạn cũ bằng đoạn mới, thêm dòng dùng chung, đảo ngược được, và sinh diff.

Đoạn cũ và mới viết với xuống dòng LF; old_raw và new_raw là đúng ký tự trong file để hoàn tác khớp từng byte.
"""
import bisect
import difflib
import re


class EditError(ValueError):
    pass


class Conflict(EditError):
    """Người dùng đã sửa đúng đoạn mà bản vá từng thay."""


def from_spans(file: str, text: str, spans: list[tuple[int, int, str]]) -> list[dict]:
    """Đổi các khoảng byte cần thay thành cặp đoạn cũ, đoạn mới, mỗi đoạn chỉ xuất hiện một lần trong file."""
    data = text.encode("utf-8", "surrogatepass")
    spans = sorted(spans)
    groups: list[list] = []
    for a, b, new in spans:
        first, last = data.count(b"\n", 0, a), data.count(b"\n", 0, b)
        if groups and first <= groups[-1][1] + 1:
            groups[-1][1] = max(last, groups[-1][1])
            groups[-1][2].append((a, b, new))
        else:
            groups.append([first, last, [(a, b, new)]])
    out_text = splice(data, spans)
    out = []
    for first, last, items in groups:
        first, last = _unique(data, out_text, first, last, items)
        out.append((first, last, items))
    if any(x[1] >= y[0] for x, y in zip(out, out[1:])):    # các đoạn đã nới chạm nhau: gộp thành một
        out = [(out[0][0], max(x[1] for x in out), spans)]
    return [{"file": file, "kind": "replace", "old": o, "new": n}
            for first, last, items in out for o, n in [_region(data, first, last, items)]]


def splice(data: bytes, spans) -> str:
    out, pos = [], 0
    for a, b, new in sorted(spans):
        if a < pos:
            raise EditError("Các đoạn sửa chồng lên nhau.")
        out += [data[pos:a], new.encode("utf-8", "surrogatepass")]
        pos = b
    return b"".join([*out, data[pos:]]).decode("utf-8", "surrogatepass")


def _region(data: bytes, first: int, last: int, items) -> tuple[str, str]:
    lines = data.split(b"\n")
    start = sum(len(x) + 1 for x in lines[:first])
    end = start + len(b"\n".join(lines[first:last + 1]))
    part = data[start:end]
    return part.decode("utf-8", "surrogatepass"), splice(part, [(a - start, b - start, new) for a, b, new in items])


def _unique(data: bytes, after: str, first: int, last: int, items) -> tuple[int, int]:
    text, total = data.decode("utf-8", "surrogatepass"), data.count(b"\n")
    while True:
        old, new = _region(data, first, last, items)
        if text.count(old) == 1 and new.strip() and after.count(new) == 1:
            return first, last
        if first == 0 and last >= total:
            return first, last
        first, last = max(0, first - 1), last if first else last + 1


# ---- áp dụng và đảo ngược trên nội dung thật của file ----
def _locate(raw: str, old: str) -> tuple[int, int]:
    lf = raw.replace("\r\n", "\n")
    n = lf.count(old) if old else 0
    if n != 1:
        raise EditError("Đoạn cũ không còn trong file." if not n else "Đoạn cũ xuất hiện nhiều lần trong file.")
    i = lf.index(old)
    marks = [m.start() - k for k, m in enumerate(re.finditer("\r\n", raw))]
    return i + bisect.bisect_left(marks, i), i + len(old) + bisect.bisect_left(marks, i + len(old))


def has_block(raw: str, block: str) -> bool:
    return f"\n{block}\n" in f"\n{raw.replace(chr(13) + chr(10), chr(10))}\n"


_IMPORT = {"java": re.compile(r"^import\s[^;\n]+;[^\n]*\n", re.M), "cs": re.compile(r"^(?:global\s+)?using\s+(?:static\s+)?[\w.]+\s*;[^\n]*\n", re.M)}


def _insert_at(raw: str, mode: str) -> int:
    """Chỗ đặt dòng thêm: sau khối import đầu file, hoặc đầu file với .env.example."""
    if mode == "top":
        return 0
    if mode in _IMPORT:
        found = list(_IMPORT[mode].finditer(raw)) or list(re.finditer(r"^package\s[^;\n]+;[^\n]*\n", raw, re.M))[:1]
        return found[-1].end() if found else 0
    pos = end = 0
    doc = None
    for i, line in enumerate(raw.splitlines(keepends=True)):
        s = line.strip()
        pos += len(line)
        if mode == "py":
            if doc:
                if doc in s:
                    doc, end = None, pos
                continue
            m = re.match(r"[rRbBuU]?(\"\"\"|''')", s)
            if m and not re.search(r"(\"\"\"|''').*\1", s):
                doc = m.group(1)
                continue
            if m or s.startswith("#") and (not end or i < 2):
                end = pos
            elif re.match(r"(from\s+\S+\s+import|import)\s", line):
                if s.endswith(("(", "\\")):
                    doc = ")" if s.endswith("(") else None
                end = pos
            elif s:
                break
        elif re.match(r"import\b.*(from\s+)?['\"].*['\"];?$|(const|let|var)\b.*\brequire\(.*\).*;?$|['\"]use strict['\"];?$|#!", s):
            end = pos
        elif s and not s.startswith(("//", "/*", "*")):
            break
    return end


def apply(raw: str, eol: str, edits: list[dict], shared=frozenset()) -> str:
    """Áp các đoạn sửa của một file, ghi old_raw, new_raw, added vào từng đoạn. shared: dòng do bản vá khác đã thêm."""
    for e in edits:
        if e["kind"] == "ensure":
            block = e["line"]
            if has_block(raw, block):
                e["added"] = block in shared
                continue
            i = _insert_at(raw, e["mode"])
            head = raw[:i]
            lead = eol if head and not head.endswith("\n") else ""
            if lead:                # file chỉ có import và không xuống dòng cuối: đặt lên đầu cho dễ hoàn tác
                i, lead = 0, ""
            raw = raw[:i] + block.replace("\n", eol) + eol + raw[i:]
            e["added"] = True
        else:
            a, b = _locate(raw, e["old"])
            e["old_raw"], e["new_raw"] = raw[a:b], e["new"].replace("\n", eol)
            raw = raw[:a] + e["new_raw"] + raw[b:]
    return raw


def reverse(raw: str, eol: str, edits: list[dict], shared=frozenset()) -> str:
    """Thay ngược. shared: dòng mà bản vá khác vẫn đang cần nên phải giữ lại."""
    for e in reversed(edits):
        if e["kind"] == "ensure":
            block = e["line"].replace("\n", eol) + eol
            i = 0 if raw.startswith(block) else raw.find("\n" + block) + 1
            if e.get("added") and e["line"] not in shared and (i or raw.startswith(block)):
                raw = raw[:i] + raw[i + len(block):]
        else:
            if raw.count(e["new_raw"]) != 1:
                raise Conflict("Đoạn mã đã vá vừa được sửa lại.")
            raw = raw.replace(e["new_raw"], e["old_raw"])
    return raw


# ---- diff ----
def _lines(text: str) -> list[str]:
    parts = text.split("\n")
    out = [x + "\n" for x in parts[:-1]]
    return out + [parts[-1] + "\n\\ No newline at end of file\n"] if parts[-1] else out


def unified(path: str, before: str, after: str, created: bool = False) -> str:
    return "".join(difflib.unified_diff(_lines(before), _lines(after), "/dev/null" if created else f"a/{path}", f"b/{path}"))


def changed_lines(diff: str) -> int:
    body = [x for x in diff.split("\n") if x[:1] in "+-" and x and not x.startswith(("+++ ", "--- "))]
    return max(sum(x[0] == "+" for x in body), sum(x[0] == "-" for x in body))


def side_by_side(diff: str) -> list[dict]:
    """Diff thành các hàng cũ bên trái, mới bên phải cho giao diện."""
    files, left, right, rows = [], 0, 0, []
    minus, plus = [], []

    def flush():
        for i in range(max(len(minus), len(plus))):
            a, b = minus[i] if i < len(minus) else None, plus[i] if i < len(plus) else None
            rows.append({"kind": "change" if a and b else "del" if a else "add", "left": a and a[0], "old": a and a[1],
                         "right": b and b[0], "new": b and b[1]})
        minus.clear()
        plus.clear()

    lines = diff.split("\n")
    for i, line in enumerate(lines):
        line = line.rstrip("\r")
        if line.startswith("--- ") and i + 1 < len(lines) and lines[i + 1].startswith("+++ "):
            flush()
            rows = []
            files.append({"path": lines[i + 1][6:].rstrip("\r"), "rows": rows, "created": line == "--- /dev/null"})
        elif line.startswith("+++ ") and lines[i - 1].startswith("--- "):
            continue
        elif m := re.match(r"@@ -(\d+)(?:,\d+)? \+(\d+)", line):
            flush()
            if rows:
                rows.append({"kind": "gap", "left": None, "old": None, "right": None, "new": None})
            left, right = int(m.group(1)), int(m.group(2))
        elif line.startswith("-"):
            minus.append((left, line[1:]))
            left += 1
        elif line.startswith("+"):
            plus.append((right, line[1:]))
            right += 1
        elif line.startswith(" "):
            flush()
            rows.append({"kind": "same", "left": left, "old": line[1:], "right": right, "new": line[1:]})
            left, right = left + 1, right + 1
    flush()
    return files
