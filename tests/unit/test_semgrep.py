"""Luật Semgrep tự viết: bắt đúng mẫu xấu, bỏ qua mẫu tốt, và gộp với kết quả của bộ phân tích chính.
Cần Semgrep đã cài: đặt AISEC_SEMGREP_HOME là thư mục chứa semgrep\\ (mặc định ~/.aisec)."""
import os
from pathlib import Path

import pytest

from auditor.index.project import load
from auditor.scan import semgrep
from auditor.scan.engine import analyze
from auditor.verify.static import judge

HOME = Path(os.environ.get("AISEC_SEMGREP_HOME") or Path.home() / ".aisec")
EXE = HOME / "semgrep" / ("Scripts/semgrep.exe" if os.name == "nt" else "bin/semgrep")
pytestmark = pytest.mark.skipif(not EXE.exists(), reason="chưa cài Semgrep (setup.bat /semgrep)")

# dòng có chữ XAU phải bị báo đúng loại lỗi ghi sau nó, mọi dòng khác phải sạch
FILES = {
    "thư mục có dấu/a b.py": '''from flask import request
def f(c):
    c.execute("SELECT " + request.args["q"])  # XAU sqli
    c.execute("SELECT ?", (request.args["q"],))
    c.execute("SELECT " + str(int(request.args["q"])))
    os.system("ping " + request.args["h"])  # XAU cmdi  # nosemgrep
    os.system("ping " + shlex.quote(request.args["h"]))
    eval(request.form["x"])  # XAU eval
    pickle.loads(request.cookies["x"])  # XAU deser
    open("d/" + request.args["f"])  # XAU path
    open("d/" + os.path.basename(request.args["f"]))
    requests.get(request.args["u"])  # XAU ssrf
''',
    "a.ts": '''app.get("/", (req, res) => {
  db.query("SELECT " + req.query.q);  // XAU sqli
  db.query("SELECT ?", [req.query.q]);
  child_process.exec("ping " + req.query.h);  // XAU cmdi
  eval(req.body.x);  // XAU eval
  fs.readFile("d/" + req.params.f, cb);  // XAU path
  fs.readFile("d/" + path.basename(req.params.f), cb);
  fetch(req.body.url);  // XAU ssrf
  db.query("SELECT " + Number(req.query.q));
});
''',
    "tests/A.java": '''class A {
  void a(HttpServletRequest r, Statement s) throws Exception {
    String q = r.getParameter("q");
    s.executeQuery("SELECT " + q);  // XAU sqli
    s.executeQuery("SELECT " + Integer.parseInt(q));
    Runtime.getRuntime().exec("ping " + q);  // XAU cmdi
    new FileReader("d/" + q);  // XAU path
    new URL(q).openStream();  // XAU ssrf
  }
  @GetMapping("/x") public Object b(@RequestParam String q, @RequestParam int n) {
    jdbc.queryForList("SELECT " + n);
    return jdbc.queryForList("SELECT " + q);  // XAU sqli
  }
}
''',
    "a.php": '''<?php
mysqli_query($c, "SELECT " . $_GET["q"]);  // XAU sqli
mysqli_query($c, "SELECT " . (int) $_GET["q"]);
$pdo->prepare("SELECT ?")->execute([$_GET["q"]]);
shell_exec("ping " . $_GET["h"]);  // XAU cmdi
shell_exec("ping " . escapeshellarg($_GET["h"]));
unserialize($_COOKIE["o"]);  // XAU deser
include "t/" . $_GET["p"];  // XAU path
echo "<p>" . $_GET["n"];  // XAU xss
echo "<p>" . htmlspecialchars($_GET["n"]);
''',
    "A.cs": '''public class A : ControllerBase {
  [HttpGet("x")]
  public IActionResult X(string q, int n) {
    var a = new SqlCommand("SELECT " + q, c);  // XAU sqli
    var b = new SqlCommand("SELECT " + int.Parse(q), c);
    var d = new SqlCommand("SELECT " + n, c);
    Process.Start("cmd.exe", "/c " + q);  // XAU cmdi
    return Ok(System.IO.File.ReadAllText("d/" + q));  // XAU path
  }
}
''',
}


@pytest.fixture
def scanned(tmp_path, monkeypatch):
    monkeypatch.setattr("auditor.system.semgrep_exe", lambda: str(EXE))
    for rel, text in FILES.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(text, encoding="utf-8")
    p = load(str(tmp_path))
    return p, semgrep.run(str(tmp_path), p)


def test_rules_and_merge(scanned):
    p, results = scanned
    want = {(rel, no, line.split("XAU ")[1].split()[0]) for rel, text in FILES.items()
            for no, line in enumerate(text.splitlines(), 1) if "XAU " in line}
    assert {(r["rel"], r["line"], r["rule"]) for r in results} == want

    base = judge(analyze(p))
    both = semgrep.merge(p, list(base), results)
    assert len({f.fingerprint for f in both}) == len(both)
    assert all(f.verdict == "undetermined" and f.severity and f.steps for f in both if f.detectors == ["semgrep"])
    assert {(f.rel, f.line, f.rule) for f in both if "semgrep" in f.detectors} == want
    assert any(f.detectors == ["builtin", "semgrep"] for f in both)


def test_semgrep_only_finding_lives_through_patches(tmp_path):
    """Phát hiện chỉ Semgrep thấy phải còn nguyên khi vá chỗ khác, và chỉ mất khi chính nó được sửa."""
    import _winapi
    import shutil

    from auditor import paths
    from tests.e2e.client import Server
    from tests.e2e.test_life import patches
    home, root = tmp_path / "home", tmp_path / "x"
    home.mkdir()
    _winapi.CreateJunction(str(HOME / "semgrep"), str(home / "semgrep"))
    shutil.copytree(paths.SAMPLE, root, ignore=shutil.ignore_patterns("__pycache__", "tests"))
    bad = root / "extra.py"
    bad.write_text('from flask import request\n\n\ndef loc(q):\n    return q.extra(where=["a=" + request.args["x"]])\n', encoding="utf-8")
    srv = Server(home)
    try:
        p = srv("POST", "/projects", json={"source": "folder", "path": str(root)})
        s = srv.scan(p["id"])

        def mine():
            f = next(x for x in srv("GET", f"/scans/{s['id']}/findings")["items"] if x["path"] == "extra.py")
            return srv("GET", "/findings/" + f["id"])
        f = mine()
        assert f["detectors"] == ["semgrep"] and f["verdict"] == "needs_review" and f["state"] == "open"
        todo = patches(srv, s["id"])
        e = srv.act(s["id"], f"/patches/{todo['sqli']['id']}/apply", "patch.applied", "patch.failed")
        assert e["type"] == "patch.applied" and mine()["state"] == "open"
        e = srv.act(s["id"], f"/findings/{f['id']}/patches", "error", "patch.failed", "patch.ready", body={"origin": "ai"})
        assert "Semgrep" in str(e["data"])
        bad.write_text("", encoding="utf-8")
        srv.act(s["id"], f"/patches/{todo['path']['id']}/apply", "patch.applied", "patch.failed")
        assert mine()["state"] == "fixed"
    finally:
        srv.stop()
        os.rmdir(home / "semgrep")
