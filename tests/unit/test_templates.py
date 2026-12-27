"""Khuôn vá phải sinh đúng mã, qua đủ cổng kiểm, và không vá khi không chắc."""
import json
import sqlite3
import subprocess
import sys

import pytest

from auditor.fix import gate, templates
from auditor.index.project import load
from auditor.scan.engine import analyze
from auditor.verify.static import judge

PY = "import os\nimport subprocess\nimport sqlite3\nfrom flask import Flask, request, session\napp = Flask(__name__)\ndb = sqlite3.connect('x')\nCOLS = 'a, b'\n\n@app.get('/x')\ndef view():\n"
JS = "const express = require('express');\nconst path = require('path');\nconst mysql = require('mysql2');\nconst app = express();\nconst db = mysql.createConnection({});\n\napp.get('/x', (req, res) => {\n"


@pytest.fixture
def fix(tmp_path):
    def run(files: dict[str, str], rule: str):
        for rel, text in files.items():
            (tmp_path / rel).write_text(text, encoding="utf-8")
        p = load(str(tmp_path))
        e = analyze(p)
        base = judge(e)
        target = next(f for f in base if f.rule == rule and f.verdict != "safe")
        made = templates.make(p, e, target)
        if made is None:
            return None
        t = gate.trial(p, base, target, gate.edits_of(p, made), {})
        assert t.ok, (t.checks, t.diff)
        return {k: v.decode().replace("\r\n", "\n") for k, v in t.data.items()}
    return run


def py(code):
    return PY + "\n".join("    " + x for x in code.split("\n")) + "\n"


def js(code):
    return JS + "\n".join("  " + x for x in code.split("\n")) + "\n});\n"


CASES = [
    ("sqli", py("q = request.args['q']\nreturn {'r': db.execute(\"SELECT * FROM t WHERE n LIKE '%\" + q + \"%' AND x = 1\").fetchall()}"),
     ["db.execute(\"SELECT * FROM t WHERE n LIKE ? AND x = 1\", (f\"%{q}%\",))"]),
    ("sqli", py("a = request.args['a']\nb = request.args['b']\ndb.execute(f\"SELECT {COLS} FROM t WHERE a = '{a}' AND b > {b}\")\nreturn {}"),
     ["db.execute(f\"SELECT {COLS} FROM t WHERE a = ? AND b > ?\", (a, b))"]),
    ("sqli", py("a = request.args['a']\ndb.execute(\"SELECT 1 FROM t WHERE k = ? AND a = '%s'\" % a, (7,))\nreturn {}"),
     ["db.execute(\"SELECT 1 FROM t WHERE k = ? AND a = ?\", (7, a))"]),
    ("sqli", py("a = request.args['a']\ndb.execute(\"SELECT 1 FROM t WHERE a = 'x-{}'\".format(a))\nreturn {}"), ["WHERE a = ?\", (f\"x-{a}\",))"]),
    ("sqli", py("a = request.args['a']\ndb.execute(f'SELECT 1 FROM t ORDER BY {a}')\nreturn {}"), None),
    ("sqli", py("a = request.args['a']\ndb.execute(f'SELECT 1 FROM {a}')\nreturn {}"), None),
    ("sqli", py("s = 'SELECT 1 FROM t WHERE 1=1'\ns += \" AND a='\" + request.args['a'] + \"'\"\ndb.execute(s)\nreturn {}"), None),
    ("sqli", py("a = request.args['a']\ndb.execute('SELECT id, ' + a + ' FROM t')\nreturn {}"), None),
    ("sqli", py("a = request.args['a']\ndb.execute('SELECT id FROM t WHERE x = 1 AND ' + a)\nreturn {}"), None),
    ("sqli", py("a = request.args['a']\ndb.execute('SELECT id FROM t WHERE NOT (' + a + ')')\nreturn {}"), None),
    ("sqli", py("a = request.args['a']\ndb.execute('SELECT id FROM t WHERE x IN (' + a + ')')\nreturn {}"), None),
    ("sqli", py("a = \"','\".join(request.args.getlist('a'))\ndb.execute(\"SELECT id FROM t WHERE x IN ('\" + a + \"')\")\nreturn {}"), None),
    ("sqli", py("a = request.args['a']\ndb.execute('INSERT INTO t (id, ' + a + ') VALUES (1, 2)')\nreturn {}"), None),
    ("sqli", py("a = request.args['a']\ndb.execute('INSERT INTO t (x, y) VALUES (1, 2), (3, ' + a + ')')\nreturn {}"), ["VALUES (1, 2), (3, ?)', (a,))"]),
    ("sqli", py("a = request.args['a']\ndb.execute('SELECT id FROM t WHERE x = lower(' + a + ') AND y BETWEEN 1 AND ' + a)\nreturn {}"), ["lower(?) AND y BETWEEN 1 AND ?', (a, a))"]),
    ("cmdi", py("options = request.args['o']\nos.system('ping -n 1 ' + options)\nreturn {}"), None),
    ("cmdi", py("h = request.args['h']\nos.system('ping -n 1 ' + h)\nreturn {}"), ["subprocess.run([\"ping\", \"-n\", \"1\", h]).returncode"]),
    ("cmdi", py("h = request.args['h']\nsubprocess.run(f'ping {h}', shell=True, check=True)\nreturn {}"), ["subprocess.run([\"ping\", h], check=True)"]),
    ("cmdi", py("h = request.args['h']\nos.system(f'cat {h} | sort')\nreturn {}"), None),
    ("path", py("return open('data/' + request.args['f']).read()"),
     ["base_dir = os.path.realpath(\"data\")", "target = os.path.realpath('data/' + request.args['f'])", "from flask import abort", "return open(target).read()"]),
    ("path", py("return open(request.args['f']).read()"), None),
    ("path", py("f = request.args.get('f')\nreturn open('data/' + f).read() if f else ''"), None),
    ("path", py("f = request.args.get('f')\nreturn f and open('data/' + f).read()"), None),
    ("path", py("f = request.args.get('f')\nx = open('data/' + f).read() or 'trống'\nreturn x"), ["target = os.path.realpath('data/' + f)"]),
    ("xss", py("rows = []\nrows.append('<li>' + request.args['n'] + '</li>')\nreturn '<ul>' + ''.join(rows) + '</ul>'"), None),
    ("xss", py("n = request.args['n']\nreturn f'<b>{n}</b>'"), ["return f'<b>{escape(n)}</b>'", "from html import escape"]),
    ("debug", "from flask import Flask\napp = Flask(__name__)\napp.run(debug=True)\n", ["app.run(debug=os.environ.get(\"APP_DEBUG\") == \"1\")", "import os"]),
]
JS_CASES = [
    ("sqli", js("db.query(`SELECT * FROM t WHERE a = '${req.query.a}'`, (e, r) => res.json(r));"), ["db.query('SELECT * FROM t WHERE a = ?', [req.query.a], (e, r) => res.json(r));"]),
    ("sqli", js("models.sequelize.query(`SELECT * FROM t WHERE a = '${req.body.a || ''}' AND b LIKE '%${req.query.b}%'`, { plain: true }).then((r) => res.json(r));"),
     ["query('SELECT * FROM t WHERE a = $1 AND b LIKE $2', { bind: [req.body.a || '', `%${req.query.b}%`], plain: true })"]),
    ("sqli", js("sequelize.query(`SELECT * FROM t WHERE a = '${req.query.a}'`).then((r) => res.json(r));"), ["query('SELECT * FROM t WHERE a = $1', { bind: [req.query.a] })"]),
    ("sqli", js("sequelize.query(`SELECT * FROM t WHERE a = '${req.query.a}' AND b = :b`, { replacements: { b: 1 } });\nres.end();"), None),
    ("sqli", js("sequelize.query(`SELECT * FROM t WHERE a = '${req.query.a}'`, options);\nres.end();"), None),
    ("sqli", js("sequelize.query(`SELECT * FROM t WHERE a = '${req.query.a}' AND b = '$5'`);\nres.end();"), None),
    ("sqli", js("sequelize.query(`SELECT * FROM ${req.query.a}`);\nres.end();"), None),
    ("sqli", js("db.query('SELECT * FROM t WHERE a LIKE \"%' + req.query.a + '%\"');\nres.end();"), ["db.query('SELECT * FROM t WHERE a LIKE ?', [`%${req.query.a}%`]);"]),
    ("path", js("res.sendFile(path.join(__dirname, 'data', req.query.f));"),
     ["const baseDir = path.resolve(__dirname);", "const target = path.resolve(path.join(baseDir, 'data', req.query.f));", "if (!target.startsWith(baseDir + path.sep)) return res.status(403).end();"]),
    ("xss", js("const row = `<li>${req.query.n}</li>`;\nres.send('<ul>' + row + '</ul>');"), None),
    ("xss", js("res.send(`<p>${req.query.n}</p>`);"), ["res.send(`<p>${escapeHtml(req.query.n)}</p>`);", "function escapeHtml(value)"]),
    ("cmdi", "const { exec } = require('child_process');\n" + js("exec('ping ' + req.query.h, (e, out) => res.json({ out }));"),
     ["execFile(\"ping\", [req.query.h], (e, out) => res.json({ out }));", "const { execFile } = require(\"node:child_process\");"]),
    ("secret", "const API_SECRET = 'kQ82hsLq0plMz71x';\nmodule.exports = { API_SECRET };\n", ["const API_SECRET = process.env.API_SECRET;"]),
]


@pytest.mark.parametrize("name,rule,code,want", [("app.py", *c) for c in CASES] + [("app.js", *c) for c in JS_CASES])
def test_template(name, rule, code, want, fix):
    got = fix({name: code}, rule)
    if want is None:
        assert got is None
    else:
        for piece in want:
            assert piece in got[name], got[name]


def test_patched_sql_really_returns_same_rows(fix, tmp_path):
    """Chạy thật câu lệnh trước và sau khi vá trên SQLite: giá trị thường cho cùng kết quả, dấu nháy không gây lỗi."""
    src = "import sqlite3\ndef find(db, request):\n    q = request.args['q']\n    return db.execute(\"SELECT n FROM t WHERE n LIKE '%\" + q + \"%' ORDER BY n\").fetchall()\n"
    flask = src.replace("def find", "from flask import Flask, request\napp = Flask(__name__)\n@app.get('/')\ndef find").replace("(db, request)", "()").replace(
        "    q =", "    db = sqlite3.connect('x')\n    q =")
    after = fix({"app.py": flask}, "sqli")["app.py"]
    line = next(x for x in after.split("\n") if "execute" in x)
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE t(n)")
    db.executemany("INSERT INTO t VALUES(?)", [("An",), ("Lan",), ("O'Brien",)])
    def run(q):
        scope = {}
        exec(f"def f(db, q):\n{line}\n", scope)
        return scope["f"](db, q)
    assert run("an") == [("An",), ("Lan",)] and run("O'B") == [("O'Brien",)] and run("' OR 1=1 --") == []


def test_owner_condition(fix):
    schema = "CREATE TABLE orders(id INTEGER, user_id INTEGER);\n"
    head = PY.replace("@app.get('/x')\ndef view():\n", "def current_user_id():\n    return session.get('user_id')\n\n@app.before_request\ndef login():\n    if current_user_id() is None:\n        abort(401)\n\n@app.get('/o/<int:i>')\ndef view(i):\n")
    got = fix({"schema.sql": schema, "app.py": head + "    return dict(db.execute('SELECT * FROM orders WHERE id = ? ORDER BY id', (i,)).fetchone())\n"}, "idor")
    assert "'SELECT * FROM orders WHERE id = ? AND user_id = ? ORDER BY id', (i, current_user_id())" in got["app.py"]


def test_node_accepts_patched_js(fix, tmp_path):
    got = fix({"app.js": js("res.send('<p>' + req.query.n + '</p>');")}, "xss")["app.js"]
    fn = got[got.index("function escapeHtml"):got.index("\n}\n") + 3]
    try:
        out = subprocess.run(["node", "-e", fn + "console.log(JSON.stringify(escapeHtml(`<b a=\"1\">'&`)))"], capture_output=True, text=True, timeout=20)
    except FileNotFoundError:
        pytest.skip("máy không có Node")
    assert json.loads(out.stdout) == "&lt;b a=&quot;1&quot;&gt;&#39;&amp;", (out.stderr, sys.platform)
