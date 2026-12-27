"""Khuôn vá Java, PHP, C#: sinh đúng mã, qua cổng kiểm, và trả None khi không chắc."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from auditor.fix import gate, templates
from auditor.index.project import load
from auditor.scan.engine import analyze
from auditor.verify.static import judge
from tests.unit import test_csharp_flows as C
from tests.unit import test_java_flows as J

KEY = "sk_l" + "ive_51HqLyjWDarjtT1zdp7dcXyZ9"
JPA = "private Connection conn;\n  private javax.persistence.EntityManager em;"
PDO = "$pdo = new PDO('sqlite::memory:');\n"
OOP = "$conn = new mysqli('h', 'u', getenv('P'), 'd');\n"
PHP = next((x for x in (shutil.which("php"), "C:/xampp/php/php.exe") if x and Path(x).exists()), None)


def patch(folder, name, text, rule):
    (folder / name).write_text(text, encoding="utf-8")
    p = load(str(folder))
    e = analyze(p)
    base = judge(e)
    target = next(f for f in base if f.rule == rule and f.verdict != "safe")
    made = templates.make(p, e, target)
    if made is None:
        return None
    t = gate.trial(p, base, target, gate.edits_of(p, made), {})
    assert t.ok, (t.checks, t.diff)
    return t.data[name].decode().replace("\r\n", "\n")


def java(code, **kw):
    return J.handler("\n".join("    " + x for x in code.split("\n")), **kw)


def cs(code):
    return C.handler("\n".join("    " + x for x in code.split("\n")))


def php(code):
    return "<?php\n" + code + "\n"


SQL = "\"SELECT * FROM t WHERE a='\" + q + \"'\""
JAVA = [
    ("sqli", java(f"Statement st = conn.createStatement();\nreturn st.executeQuery({SQL});"),
     ['PreparedStatement st = conn.prepareStatement("SELECT * FROM t WHERE a=?");\n    st.setString(1, q);\n    return st.executeQuery();']),
    ("sqli", java(f"try (Statement st = conn.createStatement()) {{\n  return st.executeQuery({SQL}).next();\n}}"),
     ['try (PreparedStatement st = conn.prepareStatement("SELECT * FROM t WHERE a=?")) {\n      st.setString(1, q);\n      return st.executeQuery().next();']),
    ("sqli", java(f"String sql = {SQL};\nStatement st = conn.createStatement();\nResultSet rs = st.executeQuery(sql);\nst.close();\nreturn rs;"),
     ['String sql = "SELECT * FROM t WHERE a=?";\n    PreparedStatement st = conn.prepareStatement(sql);\n    st.setString(1, q);', "st.executeQuery();"]),
    ("sqli", java(f"PreparedStatement st = conn.prepareStatement({SQL});\nreturn st.executeQuery();"), ['WHERE a=?");\n    st.setString(1, q);\n']),
    ("sqli", java("return jdbc.queryForList(\"SELECT * FROM t WHERE n LIKE '%\" + q + \"%'\");"), ['WHERE n LIKE ?", "%" + q + "%");']),
    ("sqli", java(f"return jdbc.query({SQL}, (rs, i) -> rs.getString(1));"), ['WHERE a=?", (rs, i) -> rs.getString(1), q);']),
    ("sqli", java(f"return em.createQuery({SQL}).getResultList();").replace("private Connection conn;", JPA), ['a=?1").setParameter(1, q).getResultList()']),
    ("sqli", java(f"return jdbc.queryForList({SQL}, String.class);"), ['WHERE a=?", String.class, q);']),
    ("sqli", java(f"return jdbc.queryForList({SQL}, java.lang.String.class);"), ['WHERE a=?", java.lang.String.class, q);']),
    ("sqli", java(f"Object[] old = {{}};\nreturn jdbc.queryForList({SQL}, old);"), None),
    ("sqli", java('return jdbc.queryForList("SELECT * FROM t ORDER BY " + q);'), None),
    ("sqli", java('return jdbc.queryForList("SELECT * FROM t WHERE a=" + q + q);'), None),
    ("sqli", java(f'Statement st = conn.createStatement();\nst.executeUpdate("DELETE FROM u");\nreturn st.executeQuery({SQL});'), None),
    ("sqli", java(f"Statement st = conn.createStatement();\nif (q != null)\n  return st.executeQuery({SQL});\nreturn null;"), None),
    ("cmdi", java('Runtime.getRuntime().exec(new String[]{"sh", "-c", "ping -c 1 " + q});\nreturn null;'), ['new String[]{"ping", "-c", "1", q}']),
    ("cmdi", java('new ProcessBuilder("bash", "-c", "ping " + q).start();\nreturn null;'), ['new ProcessBuilder("ping", q).start()']),
    ("cmdi", java('Runtime.getRuntime().exec(new String[]{"cmd", "/c", "dir " + q});\nreturn null;'), None),
    ("path", java('return new java.io.FileInputStream(new File("/data/" + q));'),
     ['Path baseDir = Paths.get("/data").toAbsolutePath().normalize();', "if (!target.startsWith(baseDir)) {", "FileInputStream(target.toFile())",
      "import org.springframework.web.server.ResponseStatusException;"]),
    ("sqli", java("PreparedStatement st = conn.prepareStatement(\"SELECT * FROM t WHERE a='\" + q + \"' AND b=? AND c=?\");\nst.setInt(1, 5);\nst.setInt(2, 6);\nreturn st.executeQuery();"),
     ["a=? AND b=? AND c=?", "st.setString(1, q);", "st.setInt(2, 5);", "st.setInt(3, 6);"]),
    ("sqli", java("PreparedStatement st = conn.prepareStatement(\"SELECT * FROM t WHERE a='\" + q + \"' AND b=?\");\nint i = 1;\nst.setInt(i++, 5);\nreturn st.executeQuery();"), None),
    ("sqli", java("PreparedStatement st = conn.prepareStatement(\"SELECT * FROM t WHERE a='\" + q + \"' AND b LIKE 'x?' AND c=?\");\nst.setInt(1, 5);\nreturn st.executeQuery();"), None),
    ("path", java('return Files.readString(Paths.get("/data", q));'), ["baseDir.resolve(q).normalize();", "Files.readString(target)"]),
    ("path", java('return q == null ? "" : Files.readString(Paths.get("/data", q));'), None),
    ("path", java("return Files.readString(Paths.get(q));"), None),
    ("xss", java('return "<p>" + q + "</p>";', returns="String"), ['"<p>" + HtmlUtils.htmlEscape(q) + "</p>"', "import org.springframework.web.util.HtmlUtils;"]),
    ("xss", java('StringBuilder sb = new StringBuilder("<ul>");\nsb.append(q).append("</ul>");\nreturn sb.toString();', returns="String"), None),
    ("secret", f'package demo;\nclass Pay {{\n  private static final String API_KEY = "{KEY}";\n}}\n', ['API_KEY = System.getenv("API_KEY");']),
    ("deser", java("return new java.io.ObjectInputStream(new java.io.ByteArrayInputStream(q.getBytes())).readObject();"), None),
]
CSHARP = [
    ("sqli", cs(f"var cmd = new SqlCommand({SQL}, _conn);\nreturn Ok(cmd.ExecuteReader());"), ['a=@p1", _conn);\n    cmd.Parameters.AddWithValue("@p1", q);\n']),
    ("sqli", cs("var sql = $\"SELECT * FROM t WHERE a='{q}'\";\nusing var cmd = new SqlCommand(sql, _conn);\nreturn Ok();"),
     ['var sql = "SELECT * FROM t WHERE a=@p1";', 'cmd.Parameters.AddWithValue("@p1", q);']),
    ("sqli", cs(f"using (var cmd = new SqlCommand({SQL}, _conn))\n{{\n  return Ok(cmd.ExecuteScalar());\n}}"), ['{\n      cmd.Parameters.AddWithValue("@p1", q);\n']),
    ("sqli", cs(f"var cmd = _conn.CreateCommand();\ncmd.CommandText = {SQL};\nreturn Ok();"), ['a=@p1";\n    cmd.Parameters.AddWithValue("@p1", q);']),
    ("sqli", cs(f"return Ok(_db.Items.FromSqlRaw({SQL}));"), ['FromSqlRaw("SELECT * FROM t WHERE a={0}", q)']),
    ("sqli", cs(f"return Ok(await _conn.QueryAsync({SQL}));"), ['a=@p1", new { p1 = q })']),
    ("sqli", cs('return Ok(_db.Items.FromSqlRaw("SELECT * FROM " + q));'), None),
    ("cmdi", cs('Process.Start("cmd.exe", "/c ping " + q);\nreturn Ok();'), ['Process.Start("ping", new[] { q });']),
    ("cmdi", cs('var p = new ProcessStartInfo { FileName = "ping", Arguments = "-n 1 " + q };\nreturn Ok(Process.Start(p));'), ['ArgumentList = { "-n", "1", q } };']),
    ("cmdi", cs('var p = new ProcessStartInfo("ping", "-n 1 " + q);\nreturn Ok(Process.Start(p));'), ['new ProcessStartInfo("ping") { ArgumentList = { "-n", "1", q } };']),
    ("cmdi", cs('var p = new ProcessStartInfo { FileName = "tar", Arguments = "-C \\"D:\\\\kho\\\\\\" -xf " + q };\nreturn Ok(Process.Start(p));'), None),
    ("cmdi", cs('var p = new ProcessStartInfo { FileName = "tar", Arguments = "-C \\"D:/kho ảnh\\" -xf C:\\\\tmp\\\\" + q + ".tar" };\nreturn Ok(Process.Start(p));'),
     ['{ "-C", "D:/kho ảnh", "-xf", "C:\\\\tmp\\\\" + q + ".tar" }']),
    ("cmdi", cs('var p = new ProcessStartInfo { FileName = "ping", Arguments = q };\nreturn Ok(Process.Start(p));'), None),
    ("sqli", cs("var cmd = new SqlCommand(\"SELECT * FROM t WHERE b=@p1 AND a='\" + q + \"'\", _conn);\nreturn Ok();"), ['b=@p1 AND a=@v1", _conn);', 'AddWithValue("@v1", q);']),
    ("cmdi", cs('Process.Start("cmd.exe", new[] { "/c", "dir " + q });\nreturn Ok();'), None),
    ("path", cs('return Ok(System.IO.File.ReadAllText(Path.Combine("/data", q)));'),
     ['Path.GetFullPath("/data") + Path.DirectorySeparatorChar;', "if (!target.StartsWith(baseDir, System.StringComparison.Ordinal))", "return NotFound();", "ReadAllText(target)"]),
    ("path", cs('var f = System.IO.File.ReadAllText("/data/" + q);\nreturn Ok(f);'), ["System.IO.Path.GetFullPath(System.IO.Path.Combine(baseDir, q))"]),
    ("path", cs('return q == null ? Ok() : Ok(System.IO.File.ReadAllText(Path.Combine("/data", q)));'), None),
    ("xss", cs('return Content("<p>" + q + "</p>", "text/html");'), ["WebUtility.HtmlEncode(q)", "using System.Net;\n"]),
    ("secret", f'namespace Demo;\npublic class Pay {{\n  private const string ApiKey = "{KEY}";\n}}\n',
     ['private static readonly string ApiKey = System.Environment.GetEnvironmentVariable("API_KEY");']),
    ("secret", f'namespace Demo;\npublic class Pay {{\n  public const string ApiKey = "{KEY}";\n}}\n', None),
]
PHPS = [
    ("sqli", php("$conn = mysqli_connect('h', 'u', getenv('P'), 'd');\n$q = $_GET['q'];\n$r = mysqli_query($conn, \"SELECT * FROM t WHERE a='$q'\");"),
     ["mysqli_prepare($conn, 'SELECT * FROM t WHERE a=?');", "mysqli_stmt_bind_param($stmt, 's', $q);", "$r = mysqli_stmt_get_result($stmt);"]),
    ("sqli", php(OOP + "$r = $conn->query(\"SELECT * FROM t WHERE a='$_GET[q]' AND n LIKE '%{$_GET['b']}'\");"),
     ["$param2 = '%' . $_GET['b'];", "$stmt->bind_param('ss', $_GET['q'], $param2);", "$r = $stmt->get_result();"]),
    ("sqli", php(OOP + "if ($conn->query(\"INSERT INTO t (a) VALUES ('$_POST[q]')\")) {\n    echo 'ok';\n}"), ["if ($stmt->execute()) {"]),
    ("sqli", php(PDO + "$rows = $pdo->query('SELECT * FROM t WHERE a = ' . $_GET['q'])->fetchAll();"), ["$stmt->execute([$_GET['q']]);\n$rows = $stmt->fetchAll();"]),
    ("sqli", php(PDO + "$st = $pdo->prepare(\"SELECT * FROM t WHERE a = '$_GET[q]'\");\n$st->execute();"), ["a = ?');\n$st->execute([$_GET['q']]);"]),
    ("sqli", php("$r = DB::select(\"SELECT * FROM t WHERE a = '\" . $_GET['q'] . \"'\");"), ["DB::select('SELECT * FROM t WHERE a = ?', [$_GET['q']])"]),
    ("sqli", php(PDO + "if (isset($_POST['ok']) && $pdo->exec(\"DELETE FROM t WHERE a = '$_POST[q]'\")) {\n    echo 1;\n}"), None),
    ("sqli", php(PDO + "$r = isset($_GET['q']) ? $pdo->query(\"SELECT * FROM t WHERE a = '$_GET[q]'\") : null;"), None),
    ("sqli", php(PDO + "while ($r = $pdo->query('SELECT * FROM t WHERE a = ' . $_GET['q'])->fetch()) { echo 1; }"), None),
    ("sqli", php(PDO + "$r = $pdo->query('SELECT * FROM t LIMIT ' . $_GET['q']);"), None),
    ("sqli", php("$r = $db->query(\"SELECT * FROM t WHERE a = '$_GET[q]'\");"), None),
    ("sqli", php(PDO + "$a = addslashes($_GET['a']);\n$pdo->query(\"SELECT * FROM t WHERE a = '\" . addslashes($_GET['a']) . \"' AND b = '$_GET[b]'\");"), None),
    ("sqli", php("class R {\n    function a() {\n        return $this->dbi->query(\"SELECT * FROM t WHERE a = '$_GET[q]'\");\n    }\n}\n$c = new mysqli('h');"), None),
    ("cmdi", php("$null = ' 2>&1';\nsystem('ping ' . $_GET['h'] . $null);"), ["system('ping ' . escapeshellarg($_GET['h']) . $null);"]),
    ("cmdi", php("$o = `ping {$_GET['h']}`;"), ["$o = shell_exec('ping ' . escapeshellarg($_GET['h']));"]),
    ("cmdi", php("system(\"ping '$_GET[h]'\");"), None),
    ("cmdi", php("system($_GET['h']);"), None),
    ("xss", php("$n = $_GET['n'];\necho \"<p>Chào $n</p>\";"), ["echo '<p>Chào ' . htmlspecialchars($n, ENT_QUOTES, 'UTF-8') . '</p>';"]),
    ("xss", "<p><?= $_GET['n'] ?></p>\n", ["<?= htmlspecialchars($_GET['n'], ENT_QUOTES, 'UTF-8') ?>"]),
    ("xss", php("echo $_GET['n'] ? '<b>' . $_GET['n'] . '</b>' : '';"), None),
    ("xss", php("$rows = [];\n$rows[] = '<li>' . $_GET['n'] . '</li>';\necho '<ul>' . implode('', $rows) . '</ul>';"), None),
    ("xss", php("function the($x) {\n    return '<b>' . $x . '</b>';\n}\necho the($_GET['n']);"), None),
    ("path", php("include 'trang/' . $_GET['p'] . '.php';"), ["$baseDir = realpath('trang');", "http_response_code(404);\n    exit;", "include $target;"]),
    ("path", php("readfile($_GET['f']);"), None),
    ("deser", php("$o = unserialize($_COOKIE['o']);"), ["unserialize($_COOKIE['o'], ['allowed_classes' => false])"]),
    ("secret", php(f"$apiKey = '{KEY}';"), ["$apiKey = getenv('API_KEY');"]),
    ("secret", php(f"class A {{\n    const API_KEY = '{KEY}';\n}}"), None),
]


@pytest.mark.parametrize("name,rule,text,want", [(n, *c) for n, box in (("DemoController.java", JAVA), ("DemoController.cs", CSHARP), ("x.php", PHPS)) for c in box])
def test_khuon(tmp_path, name, rule, text, want):
    out = patch(tmp_path, name, text, rule)
    if want is None:
        assert out is None, out
    else:
        assert out is not None
        for part in want:
            assert part in out, out


def run_php(tmp_path, code: str, get: dict) -> str:
    (tmp_path / "run.php").write_text(f"<?php $_GET = json_decode({json.dumps(json.dumps(get)).replace('$', chr(92) + '$')}, true); ?>" + code, encoding="utf-8")
    r = subprocess.run([PHP, "-n", "-d", f"extension_dir={Path(PHP).parent / 'ext'}", "-d", "extension=pdo_sqlite", "-d", "display_errors=1", "run.php"],
                       cwd=tmp_path, capture_output=True, text=True, encoding="utf-8", timeout=30, stdin=subprocess.DEVNULL)
    return r.stdout


@pytest.mark.skipif(not PHP, reason="máy không có PHP")
def test_php_da_va_chay_that(tmp_path):
    seed = PDO + "$pdo->exec(\"CREATE TABLE t (a TEXT)\");\n$pdo->exec(\"INSERT INTO t VALUES ('an'), ('o''neil')\");\n"
    query = php(seed + "$n = 0;\nforeach ($pdo->query(\"SELECT * FROM t WHERE a = '$_GET[q]'\") as $r) {\n    $n++;\n}\necho $n;")
    out = patch(tmp_path, "x.php", query, "sqli")
    assert [run_php(tmp_path, out, {"q": q}) for q in ("an", "o'neil", "không có")] == ["1", "1", "0"]

    out = patch(tmp_path, "x.php", php("$n = $_GET['n'];\necho \"<p>$n</p>\";"), "xss")
    assert run_php(tmp_path, out, {"n": "a & <b>"}) == "<p>a &amp; &lt;b&gt;</p>"

    (tmp_path / "trang").mkdir()
    (tmp_path / "trang" / "gioi.txt").write_text("trong", encoding="utf-8")
    (tmp_path / "ngoai.txt").write_text("ngoài", encoding="utf-8")
    out = patch(tmp_path, "x.php", php("readfile('trang/' . $_GET['f']);"), "path")
    assert [run_php(tmp_path, out, {"f": f}) for f in ("gioi.txt", "../ngoai.txt", "thieu.txt")] == ["trong", "", ""]
