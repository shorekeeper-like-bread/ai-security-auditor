"""Nạp ngữ pháp tree-sitter và dựng IR cho từng file, có nhớ kết quả theo SHA-256."""
import hashlib
import importlib
import sys
from functools import lru_cache

from tree_sitter import Language, Parser

from .. import paths
from ..config import ENGINE_VERSION
from ..intake.walker import LANG_NAMES
from . import ir

_GRAMMARS = {
    "python": ("tree_sitter_python", "language", "python", "Python"),
    "javascript": ("tree_sitter_javascript", "language", "javascript", "JavaScript"),
    "typescript": ("tree_sitter_typescript", "language_typescript", "javascript", "TypeScript"),
    "tsx": ("tree_sitter_typescript", "language_tsx", "javascript", "Tsx"),
    "java": ("tree_sitter_java", "language", "java", "Java"),
    "php": ("tree_sitter_php", "language_php", "php", "Php"),
    "csharp": ("tree_sitter_c_sharp", "language", "csharp", "CSharp"),
}
_PROBES = {
    "python": "def f(a):\n    return a\n",
    "javascript": "function f(a) { return a; }\n",
    "typescript": "function f(a: string): string { return a; }\n",
    "tsx": "const f = (a: string) => <b>{a}</b>;\n",
    "java": "class A { String f(String a) { return a; } }\n",
    "php": "<?php function f($a) { return $a; }\n",
    "csharp": "class A { string F(string a) { return a; } }\n",
}


@lru_cache(maxsize=None)
def _tools(lang: str):
    module, fn, builder_module, builder = _GRAMMARS[lang]
    language = Language(getattr(importlib.import_module(module), fn)())
    return Parser(language), getattr(importlib.import_module(f"{__package__}.lang.{builder_module}"), builder)


def parse(lang: str, text: str):
    return _tools(lang)[0].parse(text.encode("utf-8", "surrogatepass"))


def build(path: str, lang: str, text: str) -> ir.Module:
    parser, builder = _tools(lang)
    src = text.encode("utf-8", "surrogatepass")
    limit = sys.getrecursionlimit()
    sys.setrecursionlimit(max(limit, 6000))
    try:
        return builder(path, src).run(parser.parse(src).root_node)
    finally:
        sys.setrecursionlimit(limit)


def build_cached(path: str, lang: str, text: str) -> ir.Module:
    key = hashlib.sha256(f"{ENGINE_VERSION}|{lang}|{path}|{text}".encode("utf-8", "surrogatepass")).hexdigest()
    cache = paths.home() / "cache" / key[:2] / key
    try:
        return ir.loads(cache.read_bytes())
    except FileNotFoundError:
        pass
    except Exception:  # file nhớ hỏng thì dựng lại, không để hỏng cả lần quét
        cache.unlink(missing_ok=True)
    m = build(path, lang, text)
    cache.parent.mkdir(parents=True, exist_ok=True)
    tmp = cache.with_suffix(f".{id(m)}.tmp")
    tmp.write_bytes(ir.dumps(m))
    tmp.replace(cache)
    return m


def syntax_errors(lang: str, text: str) -> int:
    """Số chỗ sai cú pháp, để so trước và sau khi vá."""
    count, stack = 0, [parse(lang, text).root_node]
    while stack:
        n = stack.pop()
        if n.is_error or n.is_missing:
            count += 1
        if n.has_error:
            stack.extend(n.children)
    return count


def selftest() -> dict[str, str | None]:
    out: dict[str, str | None] = {}
    for lang, probe in _PROBES.items():
        name = LANG_NAMES[lang]
        try:
            m = build("probe", lang, probe)
            err = None if len(m.funcs) >= 2 and not m.errors else "không đọc được đoạn mã thử"
        except Exception as e:  # thiếu gói, sai phiên bản, DLL bị chặn: báo tên lỗi cho người dùng
            err = f"{type(e).__name__}: {e}"
        out[name] = out.get(name) or err
    return out
