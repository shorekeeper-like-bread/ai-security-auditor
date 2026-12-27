using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Data.Sqlite;

SQLitePCL.Batteries_V2.Init();
var conn = new SqliteConnection("Data Source=:memory:");
conn.Open();
using (var cmd = conn.CreateCommand())
{
    cmd.CommandText = "CREATE TABLE item (id INTEGER PRIMARY KEY, name TEXT, price INTEGER);"
        + "INSERT INTO item (name, price) VALUES ('an', 1), ('o''neil', 2), ('Bánh mì', 3)";
    cmd.ExecuteNonQuery();
}
var builder = WebApplication.CreateBuilder(args);
builder.WebHost.UseUrls("http://127.0.0.1:0");
builder.Logging.ClearProviders();
builder.Services.AddSingleton(conn);
builder.Services.AddControllers();
var app = builder.Build();
app.MapControllers();
app.Start();
Console.WriteLine("PORT " + new Uri(app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.First()).Port);
Console.In.ReadLine();
Environment.Exit(0);
