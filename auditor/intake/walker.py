"""Tìm file cần phân tích: tôn trọng .gitignore, bỏ thư viện và file sinh tự động, ghi rõ lý do bỏ."""
import os
import time
from collections import Counter
from dataclasses import dataclass, field

from pathspec import GitIgnoreSpec

from .. import paths
from ..config import MAX_FILE_BYTES

LANGS = {
    ".py": "python", ".pyw": "python",
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
    ".ts": "typescript", ".mts": "typescript", ".cts": "typescript", ".tsx": "tsx",
    ".java": "java", ".php": "php", ".phtml": "php", ".cs": "csharp",
}
LANG_NAMES = {
    "python": "Python", "javascript": "JavaScript", "typescript": "TypeScript", "tsx": "TypeScript",
    "java": "Java", "php": "PHP", "csharp": "C#",
}
CONFIG_EXT = {".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".properties", ".xml", ".sql", ".prisma"}
SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "bower_components", ".venv", "venv", "__pycache__", "site-packages",
    "dist", "build", ".next", ".nuxt", ".tox", ".mypy_cache", ".pytest_cache", ".ruff_cache", ".gradle",
    ".idea", ".vscode", ".aisec", "coverage",
}
# chỉ là thư mục sinh ra hoặc thư viện khi cạnh nó có file dự án tương ứng
SKIP_WITH = {"bin": (".csproj", ".sln"), "obj": (".csproj", ".sln"), "target": ("pom.xml",),
             "vendor": ("composer.json",)}
REASONS = {
    "gitignore": "nằm trong .gitignore",
    "library": "thư viện hoặc sản phẩm build",
    "minified": "file đã nén (minified)",
    "too_large": "lớn hơn 1 MB",
    "binary": "file nhị phân",
    "link": "liên kết trỏ ra nơi khác",
    "unreadable": "không đọc được",
}


@dataclass(slots=True)
class Entry:
    rel: str            # NFC, dấu /
    raw: str            # tên thật trên đĩa, dấu /
    lang: str | None    # None: file cấu hình, chỉ tìm khóa lộ
    size: int


@dataclass(slots=True)
class Walk:
    files: list[Entry] = field(default_factory=list)
    skipped: list[tuple[str, str, str]] = field(default_factory=list)   # (đường dẫn, ngôn ngữ, lý do)
    skipped_dirs: list[tuple[str, str]] = field(default_factory=list)
    truncated: bool = False


def is_env_file(name: str) -> bool:
    low = name.lower()
    return (low == ".env" or low.startswith(".env.")) and not low.endswith((".example", ".sample", ".template", ".dist"))


def walk(root, deadline: float | None = None) -> Walk:
    out = Walk()
    _walk(paths.io_path(root), "", [], out, deadline)
    out.files.sort(key=lambda e: e.rel)
    return out


def _ignored(rel: str, is_dir: bool, specs) -> bool:
    for base, spec in reversed(specs):
        hit = spec.check_file(rel[len(base):] + ("/" if is_dir else "")).include
        if hit is not None:
            return hit
    return False


def _walk(top: str, rel_dir: str, specs: list, out: Walk, deadline) -> None:
    if deadline and time.monotonic() > deadline:
        out.truncated = True
        return
    try:
        entries = sorted(os.scandir(top), key=lambda e: e.name)
    except OSError:
        out.skipped_dirs.append((paths.nfc(rel_dir.rstrip("/")) or ".", "unreadable"))
        return
    names = {e.name for e in entries}
    if ".gitignore" in names:
        try:
            with open(os.path.join(top, ".gitignore"), encoding="utf-8-sig", errors="replace") as f:
                specs = [*specs, (rel_dir, GitIgnoreSpec.from_lines(f))]
        except OSError:
            pass
    for e in entries:
        rel = rel_dir + e.name
        if e.is_symlink() or e.is_junction():
            out.skipped_dirs.append((paths.nfc(rel), "link"))
        elif e.is_dir():
            marker = SKIP_WITH.get(e.name.lower())
            if e.name in SKIP_DIRS or (marker and any(n.endswith(marker) for n in names)) or os.path.exists(
                os.path.join(e.path, "pyvenv.cfg")
            ):
                out.skipped_dirs.append((paths.nfc(rel), "library"))
            elif _ignored(rel, True, specs):
                out.skipped_dirs.append((paths.nfc(rel), "gitignore"))
            else:
                _walk(e.path, rel + "/", specs, out, deadline)
        else:
            _file(e, rel, specs, out)


def _file(e: os.DirEntry, rel: str, specs, out: Walk) -> None:
    ext = os.path.splitext(e.name)[1].lower()
    lang = LANGS.get(ext)
    if not (lang or ext in CONFIG_EXT or is_env_file(e.name)):
        return
    reason = None
    try:
        size = e.stat().st_size
        if _ignored(rel, False, specs):
            reason = "gitignore"
        elif e.name.lower().endswith((".min.js", ".bundle.js")):
            reason = "minified"
        elif size > MAX_FILE_BYTES:
            reason = "too_large"
        elif lang:
            with open(e.path, "rb") as f:
                head = f.read(4096)
            if b"\0" in head and not head.startswith((b"\xff\xfe", b"\xfe\xff")):
                reason = "binary"
    except OSError:
        size, reason = 0, "unreadable"
    if reason:
        if lang:
            out.skipped.append((paths.nfc(rel), lang, reason))
    else:
        out.files.append(Entry(paths.nfc(rel), rel, lang, size))


def inspect(root, seconds: float = 2.0) -> dict:
    """Xem nhanh một thư mục trước khi quét: có bao nhiêu file mỗi ngôn ngữ, bỏ qua những gì."""
    deadline = time.monotonic() + seconds
    w = walk(root, deadline)
    langs = Counter(LANG_NAMES[f.lang] for f in w.files if f.lang)
    skipped: Counter = Counter()
    for rel, reason in w.skipped_dirs:
        if reason != "library" or rel.rsplit("/", 1)[-1] == ".git":
            continue
        for _, _, files in os.walk(paths.io_path(os.path.join(root, rel))):
            skipped[rel.rsplit("/", 1)[-1]] += len(files)
            if time.monotonic() > deadline:
                w.truncated = True
                break
    code = [f for f in w.files if f.lang]
    return {
        "files_by_lang": dict(langs.most_common()), "files": len(code), "bytes": sum(f.size for f in code),
        "skipped": dict(skipped.most_common(4)), "truncated": w.truncated,
    }
