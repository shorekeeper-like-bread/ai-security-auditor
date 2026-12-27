"""Vá bốn ứng dụng thật (Servlet và Spring trên Tomcat, ASP.NET Core, Express với Sequelize, đều dùng SQLite), chạy cả bản gốc lẫn bản đã vá rồi so câu trả lời HTTP."""
import os
import queue
import shutil
import subprocess
import threading
from contextlib import contextmanager
from pathlib import Path

import httpx

from auditor.fix import gate, templates
from auditor.index.project import load
from auditor.scan.engine import analyze
from auditor.verify.static import judge

HERE = Path(__file__).parent
VS = Path("E:/DevTools/VisualStudio2022/Common7/IDE/Extensions/Microsoft/Copilot/Conversations.Service")


def first(*paths) -> Path | None:
    return next((Path(p) for p in paths if p and Path(p).exists()), None)


JDK = first(os.environ.get("AISEC_TEST_JDK"), "C:/Program Files/Android/Android Studio/jbr")
JDBC = first(os.environ.get("AISEC_TEST_SQLITE_JDBC"), "C:/Program Files/Android/Android Studio/plugins/android/lib/sqlite-jdbc-3.51.1.0.jar")
TOMCAT = first(os.environ.get("AISEC_TEST_TOMCAT"), "C:/xampp/tomcat")
SQLITE_NET = first(os.environ.get("AISEC_TEST_SQLITE_NET"), VS)
DOTNET = shutil.which("dotnet")
NODE = shutil.which("node")
# hai thư viện này máy không có sẵn, phải tự tải (cách tải ở HANDOFF.md) rồi chỉ đường
SPRING = first(os.environ.get("AISEC_TEST_SPRING"))
NODE_MODULES = first(os.environ.get("AISEC_TEST_NODE_MODULES"))


def patch_all(folder: Path) -> list[tuple[str, int]]:
    """Áp lần lượt mọi bản vá theo khuôn vào cùng thư mục. Trả các lỗi còn lại không có khuôn."""
    for _ in range(40):
        p = load(str(folder))
        e = analyze(p)
        found = judge(e)
        left = [f for f in found if f.verdict != "safe"]
        for f in left:
            made = templates.make(p, e, f)
            if made is None:
                continue
            t = gate.trial(p, found, f, gate.edits_of(p, made), {})
            assert t.ok, (f.rule, f.line, t.checks, t.diff)
            for rel, data in t.data.items():
                (folder / rel).write_bytes(data)
            break
        else:
            return [(f.rule, f.line) for f in left]
    raise AssertionError("vá mãi không hết")


def run(cmd, cwd) -> None:
    r = subprocess.run([str(x) for x in cmd], cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=110, stdin=subprocess.DEVNULL)
    assert r.returncode == 0, (r.stdout + r.stderr)[-3000:]


@contextmanager
def serve(cmd, cwd):
    proc = subprocess.Popen([str(x) for x in cmd], cwd=cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            text=True, encoding="utf-8", errors="replace")
    lines = queue.Queue()
    threading.Thread(target=lambda: [lines.put(x) for x in proc.stdout], daemon=True).start()
    try:
        while not (line := lines.get(timeout=40)).startswith("PORT "):
            pass
        with httpx.Client(base_url=f"http://127.0.0.1:{int(line[5:])}", trust_env=False, timeout=20) as http:
            yield http
    finally:
        proc.kill()
        proc.wait(10)


def pages(folder: Path) -> None:
    (folder / "trang").mkdir()
    (folder / "trang" / "gioi.txt").write_text("trong thư mục", encoding="utf-8")
    (folder / "ngoai.txt").write_text("bí mật", encoding="utf-8")


@contextmanager
def tomcat(folder: Path, main: str, code: str, *jars):
    cp = os.pathsep.join(str(x) for x in [folder / "out", JDBC, TOMCAT / "bin" / "tomcat-juli.jar", *(TOMCAT / "lib").glob("*.jar"), *jars])
    (folder / "out").mkdir()
    shutil.copy(HERE / f"{main}.java", folder / "src")         # javac không mở được đường dẫn có chữ tiếng Việt
    run([JDK / "bin" / "javac.exe", "--release", "17", "-parameters", "-encoding", "UTF-8", "-nowarn", "-cp", cp, "-d", folder / "out",
         folder / "src" / f"{main}.java", folder / "src" / code], folder)
    pages(folder)
    with serve([JDK / "bin" / "java.exe", "--enable-native-access=ALL-UNNAMED", "-cp", cp, f"shop.{main}"], folder) as http:
        yield http


@contextmanager
def java(folder: Path):
    with tomcat(folder, "Main", "Shop.java") as http:
        yield lambda kind, **q: http.get("/shop", params={"kind": kind, **q})


@contextmanager
def spring(folder: Path):
    with tomcat(folder, "SpringMain", "ItemController.java", *SPRING.glob("*.jar")) as http:
        yield lambda kind, **q: http.get(f"/shop/{kind}", params=q)


@contextmanager
def sequelize(folder: Path):
    shutil.copy(HERE / "main.js", folder / "src")
    pages(folder)
    os.environ["NODE_PATH"] = str(NODE_MODULES)
    with serve([NODE, folder / "src" / "main.js"], folder) as http:
        yield lambda kind, **q: http.get(f"/shop/{kind}", params=q)


@contextmanager
def csharp(folder: Path):
    refs = "".join(f'<Reference Include="{x.stem}"><HintPath>{x}</HintPath></Reference>'
                   for x in [SQLITE_NET / "Microsoft.Data.Sqlite.dll", *SQLITE_NET.glob("SQLitePCLRaw.*.dll")])
    native = SQLITE_NET / "runtimes" / "win-x64" / "native" / "e_sqlite3.dll"
    app = folder / "src"
    (app / "app.csproj").write_text(
        '<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><TargetFramework>net9.0</TargetFramework><ImplicitUsings>enable</ImplicitUsings>'
        f'<Nullable>enable</Nullable></PropertyGroup><ItemGroup>{refs}<None Include="{native}" CopyToOutputDirectory="Always" Link="e_sqlite3.dll"/>'
        "</ItemGroup></Project>", encoding="utf-8")
    shutil.copy(HERE / "Program.cs", app)
    run([DOTNET, "build", "app.csproj", "--nologo", "-v", "q", "-o", folder / "out"], app)
    pages(folder)
    with serve([DOTNET, folder / "out" / "app.dll"], folder) as http:
        yield lambda kind, **q: http.get(f"/shop/{kind}", params=q)
