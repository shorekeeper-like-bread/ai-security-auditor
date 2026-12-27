"""Các kiểu viết mã Python thường gặp và kết luận phải có."""
import pytest

FLASK = """import os, re, subprocess, sqlite3, html, shlex
from pathlib import Path
from flask import Flask, request, abort, session, jsonify, make_response, redirect
app = Flask(__name__)
db = sqlite3.connect("x.db")
ALLOWED = {"name", "price"}
BASE = Path("data").resolve()

"""
ROUTE = "@app.route('/x')\ndef view():\n"


def body(code: str) -> str:
    return FLASK + ROUTE + "\n".join("    " + x for x in code.strip("\n").split("\n")) + "\n"


CASES = {
    # --- SQL ---
    "nối chuỗi": ("q = request.args['q']\ndb.execute('SELECT * FROM t WHERE a=' + q)", [("sqli", "confirmed")]),
    "f-string": ("q = request.form.get('q')\ndb.execute(f'SELECT * FROM t WHERE a={q}')", [("sqli", "confirmed")]),
    "phần trăm": ("db.execute(\"SELECT * FROM t WHERE a='%s'\" % request.args['q'])", [("sqli", "confirmed")]),
    "phần trăm số": ("db.execute('SELECT * FROM t WHERE a=%d' % request.args['q'])", [("sqli", "safe")]),
    "format": ("db.execute('SELECT * FROM t WHERE a={}'.format(request.args['q']))", [("sqli", "confirmed")]),
    "tham số ràng buộc": ("db.execute('SELECT * FROM t WHERE a=?', (request.args['q'],))", []),
    "ép số": ("q = int(request.args['q'])\ndb.execute(f'SELECT * FROM t WHERE a={q}')", [("sqli", "safe")]),
    "ép số trong try": ("q = request.args['q']\ntry:\n    int(q)\nexcept ValueError:\n    abort(400)\ndb.execute(f'SELECT * FROM t WHERE a={q}')",
                        [("sqli", "safe")]),
    "type=int": ("q = request.args.get('q', type=int)\ndb.execute(f'SELECT * FROM t WHERE a={q}')", [("sqli", "safe")]),
    "danh sách cho phép": ("c = request.args.get('sort')\nif c not in ALLOWED:\n    abort(400)\ndb.execute(f'SELECT * FROM t ORDER BY {c}')",
                           [("sqli", "safe")]),
    "danh sách cho phép, mặc định": ("c = request.args.get('sort')\nif c not in ALLOWED:\n    c = 'name'\ndb.execute(f'SELECT * FROM t ORDER BY {c}')",
                                     [("sqli", "safe")]),
    "kiểm rồi vẫn chạy tiếp": ("c = request.args.get('sort')\nif c not in ALLOWED:\n    print('lạ')\ndb.execute(f'SELECT * FROM t ORDER BY {c}')",
                               [("sqli", "confirmed")]),
    "toán tử ba ngôi": ("c = request.args.get('sort')\nc = c if c in ALLOWED else 'name'\ndb.execute(f'SELECT * FROM t ORDER BY {c}')",
                        [("sqli", "safe")]),
    "bảng ánh xạ": ("cols = {'a': 'name', 'b': 'price'}\nc = cols.get(request.args.get('s'), 'name')\ndb.execute(f'SELECT * FROM t ORDER BY {c}')",
                    [("sqli", "safe")]),
    "regex neo hai đầu": ("c = request.args['c']\nif not re.fullmatch(r'[a-z_]+', c):\n    abort(400)\ndb.execute(f'SELECT {c} FROM t')", [("sqli", "safe")]),
    "regex không neo cuối": ("c = request.args['c']\nif not re.match(r'[a-z_]+', c):\n    abort(400)\ndb.execute(f'SELECT {c} FROM t')",
                             [("sqli", "undetermined")]),
    "html.escape không chặn SQL": ("q = html.escape(request.args['q'])\ndb.execute(f'SELECT * FROM t WHERE a={q}')", [("sqli", "confirmed")]),
    "hàm lạ ở giữa": ("from thirdparty import tidy\nq = tidy(request.args['q'])\ndb.execute(f'SELECT * FROM t WHERE a={q}')", [("sqli", "undetermined")]),
    "ghép dần": ("sql = 'SELECT * FROM t WHERE 1=1'\nps = []\nif request.args.get('a'):\n    sql += ' AND a = ?'\n    ps.append(request.args['a'])\ndb.execute(sql, ps)",
                 []),
    "ghép dần có lỗi": ("sql = 'SELECT * FROM t WHERE 1=1'\nif request.args.get('a'):\n    sql += ' AND a = ' + request.args['a']\ndb.execute(sql)",
                        [("sqli", "confirmed")]),
    "join dấu hỏi": ("ids = request.json['ids']\nmarks = ','.join('?' for _ in ids)\ndb.execute(f'SELECT * FROM t WHERE id IN ({marks})', ids)", [("sqli", "safe")]),
    "join giá trị": ("ids = request.json['ids']\ndb.execute('SELECT * FROM t WHERE id IN (' + ','.join(ids) + ')')", [("sqli", "confirmed")]),
    "biến môi trường": ("t = os.environ['TABLE']\ndb.execute(f'SELECT * FROM {t}')", [("sqli", "safe")]),
    # --- lệnh hệ thống ---
    "os.system": ("os.system('ping ' + request.args['h'])", [("cmdi", "confirmed")]),
    "shell=True": ("subprocess.run(f\"ping {request.args['h']}\", shell=True)", [("cmdi", "confirmed")]),
    "danh sách đối số": ("subprocess.run(['ping', request.args['h']])", []),
    "sh -c": ("subprocess.run(['sh', '-c', 'ping ' + request.args['h']])", [("cmdi", "confirmed")]),
    "shlex.quote": ("os.system('ping ' + shlex.quote(request.args['h']))", [("cmdi", "safe")]),
    # --- đường dẫn ---
    "nối đường dẫn": ("return open(os.path.join('data', request.args['f'])).read()", [("path", "confirmed")]),
    "startswith thiếu dấu cách": ("p = os.path.realpath(os.path.join('/srv/data', request.args['f']))\nif not p.startswith('/srv/data'):\n    abort(403)\nreturn open(p).read()",
                                  [("path", "undetermined")]),
    "startswith đủ": ("p = os.path.realpath(os.path.join('/srv/data', request.args['f']))\nif not p.startswith('/srv/data' + os.sep):\n    abort(403)\nreturn open(p).read()",
                      [("path", "safe")]),
    "is_relative_to chưa resolve": ("p = BASE / request.args['f']\nif not p.is_relative_to(BASE):\n    abort(403)\nreturn p.read_text()", [("path", "undetermined")]),
    "relative_to trong try": ("p = (BASE / request.args['f']).resolve()\ntry:\n    p.relative_to(BASE)\nexcept ValueError:\n    abort(403)\nreturn p.read_text()",
                              [("path", "safe")]),
    "basename": ("return open(os.path.join('data', os.path.basename(request.args['f']))).read()", [("path", "safe")]),
    "commonpath": ("b = os.path.realpath('data')\np = os.path.realpath(os.path.join(b, request.args['f']))\nif os.path.commonpath([b, p]) != b:\n    abort(403)\nreturn open(p).read()",
                   [("path", "safe")]),
    "chỉ chặn ..": ("f = request.args['f']\nif '..' in f:\n    abort(400)\nreturn open('data/' + f).read()", [("path", "undetermined")]),
    # --- XSS ---
    "trả HTML": ("return '<h1>' + request.args['n'] + '</h1>'", [("xss", "confirmed")]),
    "trả HTML đã escape": ("return '<h1>' + html.escape(request.args['n']) + '</h1>'", [("xss", "safe")]),
    "trả JSON": ("return jsonify(n=request.args['n'])", []),
    "trả dict": ("return {'n': request.args['n']}", []),
    "kiểu text/plain": ("r = make_response(request.args['n'], 200)\nreturn 'x', 200, {'Content-Type': 'text/plain'}", [("xss", "confirmed")]),
    # --- khác ---
    "SSRF": ("import requests\nrequests.get(request.args['u'])", [("ssrf", "confirmed")]),
    "SSRF máy chủ cố định": ("import requests\nrequests.get('https://api.example.com/v1/' + request.args['u'])", [("ssrf", "safe")]),
    "SSRF thiếu dấu gạch": ("import requests\nrequests.get('https://api.example.com' + request.args['u'])", [("ssrf", "confirmed")]),
    "SSRF kiểm hostname": ("import requests\nfrom urllib.parse import urlparse\nu = request.args['u']\nif urlparse(u).hostname not in ALLOWED:\n    abort(400)\nrequests.get(u)",
                           [("ssrf", "safe")]),
    "pickle": ("import pickle\npickle.loads(request.data)", [("deser", "confirmed")]),
    "yaml.load": ("import yaml\nyaml.load(request.data, Loader=yaml.Loader)", [("deser", "confirmed")]),
    "yaml an toàn": ("import yaml\nyaml.load(request.data, Loader=yaml.SafeLoader)", []),
    "eval": ("return str(eval(request.args['e']))", [("eval", "confirmed")]),
    "dừng bằng raise trong hàm": ("def deny():\n    raise ValueError()\nc = request.args['c']\nif c not in ALLOWED:\n    deny()\ndb.execute(f'SELECT {c} FROM t')", [("sqli", "safe")]),
}


@pytest.mark.parametrize("name", CASES)
def test_flask(name, audit):
    code, want = CASES[name]
    got = sorted((f.rule, f.verdict) for f in audit({"app.py": body(code)}))
    if name == "eval":
        got = [g for g in got if g[0] == "eval"]
    assert got == sorted(want)


def verdicts(findings, rule):
    return [f.verdict for f in findings if f.rule == rule]


def test_across_files_and_validators(audit):
    out = audit({
        "app.py": "from flask import Flask, request\nfrom store import find, find_safe\nfrom checks import must_be_word, is_word\n"
                  "app = Flask(__name__)\n"
                  "@app.get('/a')\ndef a():\n    return find(request.args['q'])\n"
                  "@app.get('/b')\ndef b():\n    q = request.args['q']\n    must_be_word(q)\n    return find_safe(q)\n"
                  "@app.get('/c')\ndef c():\n    q = request.args['q']\n    if not is_word(q):\n        return {}, 400\n    return find_safe(q)\n",
        "store.py": "import sqlite3\ndb = sqlite3.connect('x')\n"
                    "def run(sql):\n    return db.execute(sql).fetchall()\n"
                    "def find(q):\n    return {'r': run('SELECT * FROM t WHERE a=' + q)}\n"
                    "def find_safe(q):\n    return {'r': db.execute('SELECT * FROM t WHERE a=' + q).fetchall()}\n",
        "checks.py": "import re\ndef must_be_word(x):\n    if not re.fullmatch(r'\\w+', x):\n        raise ValueError(x)\n"
                     "def is_word(x):\n    return bool(x) and re.fullmatch(r'\\w+', x) is not None\n",
    })
    by_line = {f.line: f for f in out if f.rule == "sqli"}
    assert by_line[4].verdict == "confirmed"
    assert [s[1] for s in by_line[4].steps][0] == "app.py"
    assert by_line[8].verdict == "safe", by_line[8].reason


def test_class_repository_and_unknown_caller(audit):
    out = audit({"repo.py": "class Repo:\n    table = 'orders'\n    def __init__(self, conn):\n        self.conn = conn\n"
                            "    def by_name(self, name):\n        return self.conn.execute(f\"SELECT * FROM {self.table} WHERE n='{name}'\")\n",
                 "web.py": "import sqlite3\nfrom flask import Flask, request\nfrom repo import Repo\napp = Flask(__name__)\nrepo = Repo(sqlite3.connect('x'))\n"
                           "@app.get('/')\ndef home():\n    return {'r': repo.by_name(request.args['n'])}\n",
                 "lonely.py": "def helper(cur, name):\n    cur.execute('SELECT * FROM t WHERE n=' + name)\n"})
    got = {f.rel: f.verdict for f in out if f.rule == "sqli"}
    assert got == {"repo.py": "confirmed", "lonely.py": "undetermined"}


SCHEMA = "CREATE TABLE orders(id INTEGER PRIMARY KEY, user_id INTEGER, total INTEGER);\nCREATE TABLE products(id INTEGER, name TEXT);\n"
SHOP = ("import sqlite3\nfrom functools import wraps\nfrom flask import Flask, request, session, abort, jsonify\napp = Flask(__name__)\ndb = sqlite3.connect('x')\n"
        "def login_required(f):\n    @wraps(f)\n    def w(*a, **k):\n        if 'user_id' not in session:\n            abort(401)\n        return f(*a, **k)\n    return w\n")


@pytest.mark.parametrize("code,want", [
    ("row = db.execute('SELECT * FROM orders WHERE id=?', (oid,)).fetchone()\nreturn jsonify(row)", ["confirmed"]),
    ("row = db.execute('SELECT * FROM orders WHERE id=? AND user_id=?', (oid, session['user_id'])).fetchone()\nreturn jsonify(row)", ["safe"]),
    ("row = db.execute('SELECT * FROM orders WHERE id=?', (oid,)).fetchone()\nif row['user_id'] != session['user_id']:\n    abort(403)\nreturn jsonify(row)", ["safe"]),
    ("row = db.execute('SELECT * FROM products WHERE id=?', (oid,)).fetchone()\nreturn jsonify(row)", []),
    ("db.execute('SELECT * FROM orders WHERE id=? AND user_id=?', (oid, request.args['user_id']))\nreturn {}", ["undetermined"]),
])
def test_idor(code, want, audit):
    src = SHOP + "@app.get('/orders/<int:oid>')\n@login_required\ndef order(oid):\n" + "\n".join("    " + x for x in code.split("\n")) + "\n"
    assert verdicts(audit({"app.py": src, "schema.sql": SCHEMA}), "idor") == want


def test_idor_after_ownership_check_on_same_table(audit):
    src = SHOP + ("@app.post('/orders/<int:oid>/cancel')\n@login_required\ndef cancel(oid):\n"
                  "    row = db.execute('SELECT user_id FROM orders WHERE id=?', (oid,)).fetchone()\n"
                  "    if row is None or row['user_id'] != session['user_id']:\n        abort(404)\n"
                  "    db.execute('DELETE FROM orders WHERE id=?', (oid,))\n    return {}\n")
    assert set(verdicts(audit({"app.py": src, "schema.sql": SCHEMA}), "idor")) == {"safe"}


def test_missing_login_on_write(audit):
    src = SHOP + ("@app.post('/orders')\n@login_required\ndef add():\n    db.execute('INSERT INTO orders(total) VALUES(?)', (1,))\n    return {}\n"
                  "@app.post('/orders/clear')\ndef clear():\n    db.execute('DELETE FROM orders')\n    return {}\n"
                  "@app.post('/register')\ndef register():\n    db.execute('INSERT INTO products(name) VALUES(?)', ('a',))\n    return {}\n")
    out = [f for f in audit({"app.py": src, "schema.sql": SCHEMA}) if f.rule == "authn"]
    assert [(f.qual, f.verdict) for f in out] == [("clear", "confirmed")]


def test_login_lowers_severity(audit):
    src = SHOP + ("@app.get('/a')\n@login_required\ndef a():\n    db.execute('SELECT ' + request.args['q'])\n    return {}\n"
                  "@app.get('/b')\ndef b():\n    db.execute('SELECT 1,' + request.args['q'])\n    return {}\n")
    assert {f.qual: f.severity for f in audit({"app.py": src})} == {"a": "high", "b": "critical"}


def test_sample_code_is_low(audit):
    src = "const db = require('mysql2').createConnection({});\nconst app = require('express')();\napp.get('/', (req, res) => { db.query('SELECT ' + req.query.q); });\n"
    got = {f.rel: f.severity for f in audit({r: src for r in ("data/static/codefixes/a.js", "codefix/b.js", "snippets/c.js")}) if f.rule == "sqli"}
    assert got == {"data/static/codefixes/a.js": "low", "codefix/b.js": "low", "snippets/c.js": "critical"}


def test_fastapi(audit):
    out = audit({"main.py": """from fastapi import FastAPI, Depends, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel
import sqlite3
app = FastAPI()
db = sqlite3.connect('x')

class Item(BaseModel):
    name: str
    price: int

def get_current_user():
    raise HTTPException(401)

@app.get('/items/{item_id}')
def one(item_id: int, q: str = ''):
    db.execute(f'SELECT * FROM t WHERE id={item_id}')
    return db.execute(f"SELECT * FROM t WHERE n='{q}'").fetchall()

@app.post('/items')
def add(item: Item, user=Depends(get_current_user)):
    db.execute(f"INSERT INTO t VALUES('{item.name}')")

@app.get('/hello', response_class=HTMLResponse)
def hello(n: str):
    return f'<b>{n}</b>'
"""})
    assert sorted((f.line, f.rule, f.verdict, f.severity) for f in out) == [
        (17, "sqli", "safe", "critical"), (18, "sqli", "confirmed", "critical"), (22, "sqli", "confirmed", "high"), (26, "xss", "confirmed", "medium")]


def test_django(audit):
    out = audit({
        "shop/urls.py": "from django.urls import path, include\nurlpatterns = [path('orders/', include('orders.urls'))]\n",
        "orders/urls.py": "from django.urls import path\nfrom . import views\nurlpatterns = [path('<int:pk>/', views.detail), path('mine/<int:pk>/', views.mine), path('find/', views.Find.as_view())]\n",
        "orders/models.py": "from django.db import models\nclass Order(models.Model):\n    owner = models.ForeignKey('auth.User', on_delete=models.CASCADE)\n    total = models.IntegerField()\n",
        "orders/views.py": "from django.contrib.auth.decorators import login_required\nfrom django.http import HttpResponse, JsonResponse\nfrom django.shortcuts import get_object_or_404\n"
                           "from django.views import View\nfrom django.db import connection\nfrom .models import Order\n"
                           "@login_required\ndef detail(request, pk):\n    o = get_object_or_404(Order, pk=pk)\n    return JsonResponse({'t': o.total})\n"
                           "@login_required\ndef mine(request, pk):\n    o = Order.objects.get(pk=pk, owner=request.user)\n    return JsonResponse({'t': o.total})\n"
                           "class Find(View):\n    def get(self, request):\n        with connection.cursor() as c:\n            c.execute('SELECT * FROM orders_order WHERE t=' + request.GET['t'])\n"
                           "        return HttpResponse('<b>' + request.GET.get('t') + '</b>')\n",
    })
    assert sorted((f.line, f.rule, f.verdict) for f in out) == [
        (9, "idor", "confirmed"), (13, "idor", "safe"), (18, "sqli", "confirmed"), (19, "xss", "confirmed")]
    assert next(f for f in out if f.line == 9).route.path == "/orders/<int:pk>/"


def test_sqlalchemy(audit):
    out = audit({"app.py": SHOP + "from flask_sqlalchemy import SQLAlchemy\nfrom sqlalchemy import text\norm = SQLAlchemy(app)\n"
                 "class Order(orm.Model):\n    id = orm.Column(orm.Integer)\n    user_id = orm.Column(orm.Integer)\n"
                 "@app.get('/1/<int:i>')\n@login_required\ndef a(i):\n    return jsonify(Order.query.get(i).id)\n"
                 "@app.get('/2/<int:i>')\n@login_required\ndef b(i):\n    return jsonify(Order.query.filter_by(id=i, user_id=session['user_id']).first().id)\n"
                 "@app.get('/3')\ndef c():\n    orm.session.execute(text('SELECT * FROM orders WHERE n=' + request.args['n']))\n    return {}\n"})
    assert sorted((f.qual, f.rule, f.verdict) for f in out) == [("a", "idor", "confirmed"), ("b", "idor", "safe"), ("c", "sqli", "confirmed")]


def test_config_and_secrets(audit):
    out = audit({
        "app.py": "import os, jwt\nfrom flask import Flask\nfrom flask_cors import CORS\napp = Flask(__name__)\nCORS(app, supports_credentials=True)\n"
                  "API_TOKEN = os.environ['API_TOKEN']\nPASSWORD_FIELD = 'password'\nDB_PASSWORD = 'S3cr3t!pass'\nTOKEN_URL = 'https://a.b/c1234567890'\n"
                  "def who(t):\n    return jwt.decode(t, options={'verify_signature': False})\napp.run(debug=True)\n",
        ".env": "STRIPE_SECRET=abcd1234efgh5678ijkl\nDEBUG=1\n",
        "tests/test_x.py": "PASSWORD = 'Tr0ub4dor&3xyz'\n",
    })
    assert sorted((f.rel, f.line, f.rule, f.verdict) for f in out) == [
        (".env", 1, "secret", "confirmed"), ("app.py", 5, "cors", "confirmed"), ("app.py", 8, "secret", "confirmed"),
        ("app.py", 11, "jwt", "confirmed"), ("app.py", 12, "debug", "confirmed")]
    assert not any("S3cr3t" in f.reason or "abcd1234" in f.reason for f in out)
