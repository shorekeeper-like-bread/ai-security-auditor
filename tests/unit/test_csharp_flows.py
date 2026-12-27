"""C#: ASP.NET Core, ADO.NET, Entity Framework."""
import pytest

HEAD = """using System.Data.SqlClient;
using Microsoft.AspNetCore.Mvc;
namespace Demo;
[ApiController]
[Route("api/[controller]")]
public class DemoController : ControllerBase {
  private static readonly HashSet<string> Cols = new() { "name", "price" };
  private readonly SqlConnection _conn;
  private readonly AppDb _db;
  private readonly HttpClient _http;
  public DemoController(SqlConnection conn, AppDb db) { _conn = conn; _db = db; }
"""


def handler(code: str, params="string q") -> str:
    return HEAD + f'  [HttpGet("x")]\n  public async Task<IActionResult> X({params}) {{\n' + code + "\n  }\n}\n"


CASES = {
    "nối SQL": ('var cmd = new SqlCommand("SELECT * FROM t WHERE a=\'" + q + "\'", _conn);\nreturn Ok(cmd.ExecuteReader());', [("sqli", "confirmed")]),
    "chuỗi nội suy": ('var sql = $"SELECT * FROM t WHERE a=\'{q}\'";\nusing var cmd = new SqlCommand(sql, _conn);\nreturn Ok();', [("sqli", "confirmed")]),
    "CommandText": ('var cmd = _conn.CreateCommand();\ncmd.CommandText = "SELECT * FROM t WHERE a=" + q;\nreturn Ok();', [("sqli", "confirmed")]),
    "tham số": ('var cmd = new SqlCommand("SELECT * FROM t WHERE a=@a", _conn);\ncmd.Parameters.AddWithValue("@a", q);\nreturn Ok();', []),
    "Dapper": ('return Ok(await _conn.QueryAsync("SELECT * FROM t WHERE a=@q", new { q }));', []),
    "FromSqlRaw": ('return Ok(_db.Items.FromSqlRaw("SELECT * FROM t WHERE a=" + q));', [("sqli", "confirmed")]),
    "FromSqlInterpolated": ('return Ok(_db.Items.FromSqlInterpolated($"SELECT * FROM t WHERE a={q}"));', []),
    "int.Parse": ('var id = int.Parse(q);\nvar cmd = new SqlCommand($"SELECT * FROM t WHERE a={id}", _conn);\nreturn Ok();', [("sqli", "safe")]),
    "TryParse": ('if (!int.TryParse(q, out var id)) return BadRequest();\nvar cmd = new SqlCommand($"SELECT * FROM t WHERE a={id}", _conn);\nreturn Ok();', [("sqli", "safe")]),
    "Contains": ('if (!Cols.Contains(q)) return BadRequest();\nvar cmd = new SqlCommand("SELECT * FROM t ORDER BY " + q, _conn);\nreturn Ok();', [("sqli", "safe")]),
    "switch": ('var c = q switch { "a" => "name", _ => "price" };\nvar cmd = new SqlCommand("SELECT * FROM t ORDER BY " + c, _conn);\nreturn Ok();', [("sqli", "safe")]),
    "Regex": ('if (!Regex.IsMatch(q, "^[a-z]+$")) return BadRequest();\nvar cmd = new SqlCommand("SELECT * FROM t ORDER BY " + q, _conn);\nreturn Ok();', [("sqli", "safe")]),
    "cmd.exe": ('Process.Start("cmd.exe", "/c ping " + q);\nreturn Ok();', [("cmdi", "confirmed")]),
    "ProcessStartInfo": ('var i = new ProcessStartInfo { FileName = "ping", Arguments = q };\nreturn Ok();', [("cmdi", "undetermined")]),
    "đọc file": ('return Ok(System.IO.File.ReadAllText(Path.Combine("data", q)));', [("path", "confirmed")]),
    "đọc file có kiểm": ('var root = Path.GetFullPath("data") + Path.DirectorySeparatorChar;\nvar p = Path.GetFullPath(Path.Combine(root, q));\nif (!p.StartsWith(root)) return Forbid();\nreturn PhysicalFile(p, "text/plain");', [("path", "safe")]),
    "GetFileName": ('return PhysicalFile("/data/" + Path.GetFileName(q), "text/plain");', [("path", "safe")]),
    "Content html": ('return Content("<b>" + q + "</b>", "text/html");', [("xss", "confirmed")]),
    "Content chữ thường": ('return Content("<b>" + q + "</b>");', []),
    "HttpClient": ('return Ok(await _http.GetStringAsync(q));', [("ssrf", "confirmed")]),
    "BinaryFormatter": ('return Ok(new BinaryFormatter().Deserialize(Request.Body));', [("deser", "confirmed")]),
}


@pytest.mark.parametrize("name", CASES)
def test_aspnet(name, audit):
    code, want = CASES[name]
    assert sorted((f.rule, f.verdict) for f in audit({"DemoController.cs": handler(code)})) == sorted(want)


MODEL = {"AppDb.cs": "namespace Demo;\npublic class AppDb : DbContext { public DbSet<Order> Orders { get; set; } }\n",
         "Order.cs": "namespace Demo;\npublic class Order {\n  public int Id { get; set; }\n  public string UserId { get; set; }\n}\n"}


@pytest.mark.parametrize("code,want", [
    ("return Ok(await _db.Orders.FirstOrDefaultAsync(o => o.Id == id));", "confirmed"),
    ("return Ok(await _db.Orders.FindAsync(id));", "confirmed"),
    ("var me = User.FindFirstValue(\"sub\");\nreturn Ok(_db.Orders.Where(o => o.Id == id && o.UserId == me).FirstOrDefault());", "safe"),
    ("var o = await _db.Orders.FindAsync(id);\nif (o.UserId != User.Identity.Name) return Forbid();\nreturn Ok(o);", "safe"),
])
def test_idor(code, want, audit):
    text = handler(code, "int id").replace("[ApiController]", "[ApiController, Authorize]")
    got = audit({**MODEL, "DemoController.cs": text})
    assert [(f.rule, f.verdict) for f in got] == [("idor", want)]
    assert got[0].route.path == "/api/demo/x" and got[0].route.auth


def test_minimal_api_dto_and_login(audit):
    got = audit({"Program.cs": '''var app = builder.Build();
var g = app.MapGroup("/v1");
g.MapGet("/tim", (string q, SqlConnection c) => c.Query("SELECT * FROM t WHERE a=" + q));
app.MapPost("/luu", (Dto d, SqlConnection c) => c.Execute("INSERT INTO t VALUES (@Ten)", d)).RequireAuthorization();
app.MapPost("/sua", (Dto d, SqlConnection c) => c.Execute($"UPDATE t SET a='{d.Ten}' WHERE id={d.Ma}"));
''', "Dto.cs": "public record Dto(string Ten, int Ma);\n"})
    assert sorted((f.line, f.rule, f.verdict) for f in got) == [(3, "sqli", "confirmed"), (5, "authn", "confirmed"), (5, "sqli", "confirmed")]
    assert next(f for f in got if f.line == 3).route.path == "/v1/tim"
    assert "d.Ten" in next(f for f in got if f.rule == "sqli" and f.line == 5).reason


def test_this_as_argument(audit):
    """`this` là từ khóa trần trong cây cú pháp: file không được bị bỏ qua vì nó."""
    assert audit({"A.cs": "class A : IDisposable {\n  public void Dispose() => GC.SuppressFinalize(this);\n}\n"}) == []
