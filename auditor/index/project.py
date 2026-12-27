"""Một dự án đã đọc vào bộ nhớ: nội dung file, IR, cách nối import giữa các file, bảng dữ liệu."""
import os
import posixpath
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field

from .. import paths
from ..config import POOL_MIN_FILES, POOL_WORKERS
from ..intake import textio, walker
from . import ir, parse
from .tables import Table, collect

JS_EXT = (".js", ".ts", ".tsx", ".jsx", ".mjs", ".cjs", ".mts", ".cts")
JS_LANGS = {"javascript", "typescript", "tsx"}
NAMESPACED = {"java", "php", "csharp"}      # tên lớp tìm theo gói hoặc namespace, không theo đường dẫn file


@dataclass(slots=True)
class SourceFile:
    rel: str
    raw: str
    lang: str | None
    text: str
    lines: list[str]
    sha: str
    size: int
    module: ir.Module | None = None
    status: str = "parsed"
    reason: str | None = None


@dataclass
class Project:
    root: str
    files: dict[str, SourceFile]
    walk: walker.Walk
    tables: dict[str, Table] = field(default_factory=dict)
    _resolved: dict = field(default_factory=dict)

    def __post_init__(self):
        self.tables = collect(self.files.values())
        self.dirs = {posixpath.dirname(f) for f in self.files}
        self.types: dict[tuple[str, str], list[str]] = {}       # (ngôn ngữ, tên lớp hoặc hàm) -> các file khai báo
        for f in self.code:
            if f.lang in NAMESPACED:
                own = [c.name for c in f.module.classes.values()] + [g.name for g in f.module.funcs.values() if g.kind == "function"]
                for name in set(own):
                    self.types.setdefault((f.lang, name), []).append(f.rel)
        for d in list(self.dirs):
            while d:
                d = posixpath.dirname(d)
                self.dirs.add(d)

    # ---- đọc ----
    def line(self, rel: str, no: int) -> str:
        f = self.files.get(rel)
        return f.lines[no - 1].strip() if f and 0 < no <= len(f.lines) else ""

    def source(self, rel: str, node) -> str:
        """Đoạn mã gốc của một nút IR."""
        return self.files[rel].text.encode("utf-8", "surrogatepass")[node.a:node.b].decode("utf-8", "replace")

    @property
    def code(self):
        return [f for f in self.files.values() if f.module]

    def overlay(self, changes: dict[str, bytes]) -> "Project":
        """Bản sao trong bộ nhớ với vài file đã đổi, dùng để kiểm bản vá mà không chạm vào đĩa."""
        files = dict(self.files)
        for rel, data in changes.items():
            old = files.get(rel)
            entry = walker.Entry(rel, old.raw if old else rel, old.lang if old else _lang(rel), len(data))
            files[rel] = make(entry, data, cached=False)
        return Project(self.root, files, self.walk)

    # ---- nối import ----
    def resolve(self, rel: str, spec: str) -> str | None:
        """Đường dẫn file (hoặc thư mục gói, kết thúc bằng /) mà `spec` trỏ tới. None nếu là thư viện ngoài."""
        lang = self.files[rel].lang
        key = (posixpath.dirname(rel), spec, lang in JS_LANGS)
        if key not in self._resolved:
            self._resolved[key] = (self._include if lang in NAMESPACED else self._js if key[2] else self._python)(key[0], spec)
        return self._resolved[key]

    def declares(self, rel: str, name: str, space: str) -> str | None:
        """File khai báo một lớp. Trùng tên thì chọn theo gói đã import, rồi tới cùng gói."""
        found = self.types.get((self.files[rel].lang, name), [])
        if len(found) < 2:
            return found[0] if found else None
        m = self.files[rel].module
        for want in (space, m.namespace, *m.stars):
            near = [f for f in found if self.files[f].module.namespace == want]
            if len(near) == 1:
                return near[0]
        return rel if rel in found else None

    def _include(self, here: str, spec: str) -> str | None:
        """require 'a/b.php' của PHP: tính từ thư mục chứa file, rồi từ gốc dự án."""
        for p in (posixpath.normpath(posixpath.join(here, spec)), posixpath.normpath(spec)):
            if p in self.files and self.files[p].module:
                return p
        return None

    def _python(self, here: str, spec: str) -> str | None:
        name = spec.lstrip(".")
        level = len(spec) - len(name)
        tail = name.replace(".", "/")
        if level:
            base = here
            for _ in range(level - 1):
                base = posixpath.dirname(base)
            return self._py_at(base, tail)
        base = here
        while True:
            hit = self._py_at(base, tail)
            if hit:
                return hit
            if not base:
                return self._py_at("src", tail)
            base = posixpath.dirname(base)

    def _py_at(self, base: str, tail: str) -> str | None:
        p = posixpath.join(base, tail).rstrip("/") if tail else base
        if p + ".py" in self.files:
            return p + ".py"
        init = posixpath.join(p, "__init__.py")
        if init in self.files:
            return init
        return p + "/" if p and p in self.dirs and any(
            f.startswith(p + "/") and f.endswith(".py") for f in self.files) else None

    def _js(self, here: str, spec: str) -> str | None:
        if spec.startswith("."):
            bases = [posixpath.normpath(posixpath.join(here, spec))]
        elif spec.startswith(("@/", "~/")):
            bases = ["src/" + spec[2:], spec[2:]]
        elif spec.startswith("src/"):
            bases = [spec]
        else:
            return None
        for p in bases:
            p = "" if p == "." else p
            stem = posixpath.splitext(p)[0]
            tries = [p, *(p + e for e in JS_EXT), *(posixpath.join(p, "index" + e) for e in JS_EXT)]
            if p.endswith((".js", ".mjs", ".cjs", ".jsx")):
                tries += [stem + e for e in (".ts", ".tsx", ".mts", ".cts")]
            for t in tries:
                if t in self.files and self.files[t].module:
                    return t
        return None


def _lang(rel: str) -> str | None:
    return walker.LANGS.get(posixpath.splitext(rel)[1].lower())


def make(entry: walker.Entry, data: bytes, cached: bool = True) -> SourceFile:
    t = textio.decode(data)
    f = SourceFile(entry.rel, entry.raw, entry.lang, t.text, t.text.split("\n"), t.sha256, t.size)
    if entry.lang:
        try:
            f.module = (parse.build_cached if cached else parse.build)(entry.rel, entry.lang, t.text)
            if f.module.errors:
                f.status, f.reason = "partial", "có chỗ sai cú pháp"
        except Exception as e:  # một file lạ không được làm dừng cả lần quét
            f.status, f.reason = "skipped", f"không phân tích được ({type(e).__name__})"
    return f


def _read(job) -> SourceFile:
    root, entry = job
    try:
        return make(entry, textio.read_bytes(os.path.join(root, entry.raw)))
    except OSError as e:
        return SourceFile(entry.rel, entry.raw, entry.lang, "", [], "", entry.size, None, "skipped", f"không đọc được ({e.strerror})")


def load(root: str, progress=None) -> Project:
    """Đọc và phân tích toàn bộ dự án. progress(số file xong, tổng, tên file) được gọi đều đặn."""
    w = walker.walk(root)
    jobs = [(str(root), e) for e in w.files]
    files: dict[str, SourceFile] = {}

    def collect(results):
        for i, f in enumerate(results, 1):
            files[f.rel] = f
            if progress:
                progress(i, len(jobs), f.rel)

    if sum(1 for e in w.files if e.lang) > POOL_MIN_FILES:
        with ProcessPoolExecutor(min(POOL_WORKERS, os.cpu_count() or 1)) as pool:
            collect(pool.map(_read, jobs, chunksize=16))
    else:
        collect(map(_read, jobs))
    return Project(str(root), files, w)


def prune_cache(max_files: int = 40_000) -> None:
    """Giữ bộ nhớ đệm IR không phình mãi: bỏ các file cũ nhất khi vượt ngưỡng."""
    entries = [e for d in os.scandir(paths.sub("cache")) if d.is_dir() for e in os.scandir(d.path)]
    if len(entries) > max_files:
        entries.sort(key=lambda e: e.stat().st_mtime)
        for e in entries[:len(entries) - max_files // 2]:
            os.unlink(e.path)
