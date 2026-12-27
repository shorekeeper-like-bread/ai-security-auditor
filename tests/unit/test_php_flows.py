"""PHP thuần và Laravel."""
import pytest

CASES = {
    "tên lớp không phải mật khẩu": ("$routes = ['/user-password' => 'App\\\\Controllers\\\\UserPasswordController'];", []),
    "nối SQL": ("$q = $_GET['q'];\n$r = mysqli_query($conn, \"SELECT * FROM t WHERE a='$q'\");", [("sqli", "confirmed")]),
    "PDO tham số": ("$st = $pdo->prepare('SELECT * FROM t WHERE a = ?');\n$st->execute([$_GET['q']]);", []),
    "PDO nối chuỗi": ("$st = $pdo->query('SELECT * FROM t WHERE a = ' . $_GET['q']);", [("sqli", "confirmed")]),
    "ép kiểu số": ("$id = (int) $_GET['id'];\n$pdo->query(\"SELECT * FROM t WHERE id = $id\");", [("sqli", "safe")]),
    "intval": ("$pdo->query('SELECT * FROM t WHERE id = ' . intval($_GET['id']));", [("sqli", "safe")]),
    "in_array": ("$c = $_GET['c'];\nif (!in_array($c, ['a', 'b'], true)) { exit; }\n$pdo->query(\"SELECT * FROM t ORDER BY $c\");", [("sqli", "safe")]),
    "bảng tra": ("$map = ['a' => 'ten', 'b' => 'gia'];\n$c = $map[$_GET['c']] ?? 'ten';\n$pdo->query(\"SELECT * FROM t ORDER BY $c\");", [("sqli", "safe")]),
    "preg_match": ("$c = $_GET['c'];\nif (!preg_match('/^[a-z]+$/', $c)) die('sai');\n$pdo->query(\"SELECT * FROM t ORDER BY $c\");", [("sqli", "safe")]),
    "implode": ("$w = [];\n$w[] = \"a = '\" . $_GET['a'] . \"'\";\n$pdo->query('SELECT * FROM t WHERE ' . implode(' AND ', $w));", [("sqli", "confirmed")]),
    "sprintf %d": ("$pdo->query(sprintf('SELECT * FROM t WHERE id = %d', $_GET['id']));", [("sqli", "safe")]),
    "lệnh": ("echo shell_exec('ping ' . $_GET['h']);", [("cmdi", "confirmed")]),
    "lệnh có bọc": ("system('ping ' . escapeshellarg($_GET['h']));", [("cmdi", "safe")]),
    "backtick": ("$o = `ping {$_GET['h']}`;", [("cmdi", "confirmed")]),
    "in ra trang": ("echo '<p>' . $_GET['n'] . '</p>';", [("xss", "confirmed")]),
    "in đã đổi ký tự": ("echo '<p>' . htmlspecialchars($_GET['n']) . '</p>';", [("xss", "safe")]),
    "json": ("header('Content-Type: application/json');\necho $_GET['n'];", []),
    "include": ("include 'trang/' . $_GET['p'] . '.php';", [("path", "confirmed")]),
    "basename": ("readfile('tai/' . basename($_GET['f']));", [("path", "safe")]),
    "realpath thiếu dấu": ("$p = realpath('/data/' . $_GET['f']);\nif (strpos($p, '/data/') !== 0) exit;\nreadfile($p);", [("path", "safe")]),
    "unserialize": ("$o = unserialize($_COOKIE['o']);", [("deser", "confirmed")]),
    "unserialize không lớp": ("$o = unserialize($_COOKIE['o'], ['allowed_classes' => false]);", []),
    "eval": ("eval($_POST['c']);", [("eval", "confirmed")]),
    "curl": ("$c = curl_init($_GET['url']);", [("ssrf", "confirmed")]),
    "file_get_contents url": ("$t = file_get_contents($_GET['url']);", [("ssrf", "confirmed")]),
}


@pytest.mark.parametrize("name", CASES)
def test_plain(name, audit):
    code, want = CASES[name]
    assert sorted((f.rule, f.verdict) for f in audit({"x.php": "<?php\n" + code + "\n"})) == sorted(want)


def test_template_and_include(audit):
    got = audit({
        "db.php": "<?php\n$pdo = new PDO('sqlite::memory:');\nfunction sach($x) { return str_replace([\"'\"], '', $x); }\n",
        "auth.php": "<?php\nsession_start();\nif (!isset($_SESSION['user_id'])) { header('Location: login.php'); exit; }\n",
        "xem.php": "<?php require 'db.php'; $t = $_GET['t']; ?>\n<ul><?php foreach ($ds as $d): ?><li><?= $d ?></li><?php endforeach ?></ul>\n<h1><?= $t ?></h1>\n",
        "xoa.php": "<?php\nrequire_once __DIR__ . '/auth.php';\nrequire 'db.php';\n$pdo->prepare('DELETE FROM t WHERE id = ?')->execute([$_POST['id']]);\n",
        "sua.php": "<?php\nrequire 'db.php';\n$pdo->prepare('UPDATE t SET a = ? WHERE id = 1')->execute([$_POST['a']]);\n",
    })
    got.sort(key=lambda f: f.rel)
    assert [(f.rel, f.rule, f.verdict) for f in got] == [("sua.php", "authn", "confirmed"), ("xem.php", "xss", "confirmed")]
    assert got[1].line == 3 and "$_GET['t']" in got[1].reason


ROUTES = """<?php
use Illuminate\\Support\\Facades\\Route;
use App\\Http\\Controllers\\OrderController;
Route::middleware('auth')->prefix('api')->group(function () {
    Route::get('/don/{id}', [OrderController::class, 'show']);
    Route::get('/cua-toi/{id}', [OrderController::class, 'mine']);
    Route::get('/chinh-sach/{id}', [OrderController::class, 'policy']);
});
Route::get('/tim', 'OrderController@search');
Route::post('/nhap', function (Illuminate\\Http\\Request $request) { DB::table('t')->insert(['a' => $request->a]); })->middleware('auth');
"""
CONTROLLER = """<?php
namespace App\\Http\\Controllers;
use App\\Models\\Order;
use Illuminate\\Http\\Request;
use Illuminate\\Support\\Facades\\DB;
class OrderController extends Controller {
    public function show($id) { return Order::findOrFail($id); }
    public function mine($id) { return Order::where('id', $id)->where('user_id', auth()->id())->first(); }
    public function policy($id) { $o = Order::find($id); $this->authorize('view', $o); return $o; }
    public function search(Request $request) {
        DB::select('select * from orders where a = ?', [$request->input('a')]);
        return Order::orderByRaw($request->input('sort'))->get();
    }
}
"""


def test_laravel(audit):
    got = audit({
        "routes/web.php": ROUTES, "app/Http/Controllers/OrderController.php": CONTROLLER,
        "app/Models/Order.php": "<?php\nnamespace App\\Models;\nuse Illuminate\\Database\\Eloquent\\Model;\nclass Order extends Model {}\n",
        "database/migrations/1_orders.php": "<?php\nSchema::create('orders', function (Blueprint $table) {\n  $table->id();\n  $table->foreignId('user_id');\n});\n",
    })
    assert [(f.line, f.rule, f.verdict) for f in got] == [(7, "idor", "confirmed"), (8, "idor", "safe"), (9, "idor", "safe"), (12, "sqli", "confirmed")]
    assert got[0].route.path == "/api/don/{id}" and got[0].route.auth and got[3].route.path == "/tim" and not got[3].route.auth
