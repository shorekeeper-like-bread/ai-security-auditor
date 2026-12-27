"""Nạp danh mục luật và biên dịch mẫu tên hàm. Mẫu: * là chuỗi bất kỳ, {a,b} là một trong các lựa chọn."""
import json
import re
from functools import lru_cache
from pathlib import Path

DATA = json.loads(Path(__file__).with_name("catalog.json").read_text(encoding="utf-8"))
RULES: dict[str, dict] = DATA["rules"]
FITS: dict[str, frozenset[str]] = {k: frozenset(v) for k, v in DATA["fits"].items()}
PROTECTIONS: dict[str, str] = DATA["protections"]
FAMILY = {"python": "python", "javascript": "javascript", "typescript": "javascript", "tsx": "javascript",
          "java": "java", "php": "php", "csharp": "csharp"}
DEEP = {"python", "javascript", "typescript", "tsx"}    # mức A: theo dữ liệu qua nhiều hàm, nhiều file


def rule(rule_id: str) -> dict:
    return RULES[rule_id]


def _regex(pattern: str) -> str:
    out = []
    for part in re.split(r"(\{[^}]*\}|\*)", pattern):
        if part == "*":
            out.append(".*")
        elif part.startswith("{") and part.endswith("}"):
            out.append("(?:" + "|".join(_regex(x) for x in part[1:-1].split(",")) + ")")
        else:
            out.append(re.escape(part))
    return "".join(out)


class Matcher:
    """Tra nhanh một tên hàm đầy đủ trong danh sách mẫu, có nhớ kết quả."""

    def __init__(self, entries, key=None):
        self.entries = [(re.compile(_regex(key(e) if key else e)), e) for e in entries]
        self.cache: dict[str, list] = {}

    def __call__(self, path: str) -> list:
        hit = self.cache.get(path)
        if hit is None:
            hit = self.cache[path] = [e for rx, e in self.entries if rx.fullmatch(path)]
        return hit


class Language:
    def __init__(self, data: dict):
        self.remote = Matcher(data["sources"]["remote"])
        self.local = Matcher(data["sources"]["local"])
        self.identity = Matcher(data["identity"])
        self.sinks = Matcher(data["sinks"], lambda e: e["call"])
        self.clean = Matcher(data["clean"], lambda e: e["call"])
        self.absorb = Matcher(data["absorb"])
        self.passes = Matcher(data["pass"])
        self.exits = Matcher(data["exits"])
        self.assign_sinks = {a: e for e in data.get("assign_sinks", []) for a in e["attr"]}


@lru_cache(maxsize=None)
def language(lang: str) -> Language:
    return Language(DATA["languages"][FAMILY[lang]])
