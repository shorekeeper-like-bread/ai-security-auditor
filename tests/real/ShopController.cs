using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.Sqlite;

namespace Shop;

[ApiController]
[Route("shop")]
public class ShopController : ControllerBase
{
    private readonly SqliteConnection _conn;

    public ShopController(SqliteConnection conn)
    {
        _conn = conn;
    }

    private static string Text(SqliteDataReader rs)
    {
        var s = "";
        while (rs.Read()) s += rs.GetString(0) + ";";
        return s;
    }

    [HttpGet("name")]
    public IActionResult ByName(string q)
    {
        using var cmd = new SqliteCommand("SELECT name FROM item WHERE name = '" + q + "'", _conn);
        using var rs = cmd.ExecuteReader();
        return Ok(Text(rs));
    }

    [HttpGet("like")]
    public IActionResult Like(string q)
    {
        var sql = $"SELECT name FROM item WHERE name LIKE '%{q}%' ORDER BY id";
        using var cmd = _conn.CreateCommand();
        cmd.CommandText = sql;
        using var rs = cmd.ExecuteReader();
        return Ok(Text(rs));
    }

    [HttpGet("id")]
    public IActionResult ById(string q)
    {
        var cmd = _conn.CreateCommand();
        cmd.CommandText = "SELECT name FROM item WHERE id = " + q;
        using var rs = cmd.ExecuteReader();
        return Ok(Text(rs));
    }

    [HttpGet("two")]
    public IActionResult Two(string q, int price)
    {
        using var cmd = new SqliteCommand("SELECT name FROM item WHERE price >= @p1 AND name <> '" + q + "' ORDER BY id", _conn);
        cmd.Parameters.AddWithValue("@p1", price);
        using var rs = cmd.ExecuteReader();
        return Ok(Text(rs));
    }

    [HttpGet("add")]
    public IActionResult Add(string q)
    {
        using var cmd = new SqliteCommand($"INSERT INTO item (name, price) VALUES ('{q}', 5)", _conn);
        return Ok(cmd.ExecuteNonQuery().ToString());
    }

    [HttpGet("echo")]
    public IActionResult Echo(string q)
    {
        var info = new ProcessStartInfo { FileName = "findstr", Arguments = "/c:" + q + " trang\\gioi.txt", RedirectStandardOutput = true };
        using var p = Process.Start(info)!;
        return Ok(p.StandardOutput.ReadToEnd().Trim());
    }

    [HttpGet("page")]
    public IActionResult Page(string q)
    {
        var full = Path.Combine("trang", q);
        if (q == "thieu.txt") return NotFound();
        return Ok(System.IO.File.ReadAllText(full));
    }

    [HttpGet("hello")]
    public IActionResult Hello(string q)
    {
        return Content("<p>Chào " + q + "</p>", "text/html; charset=utf-8");
    }
}
