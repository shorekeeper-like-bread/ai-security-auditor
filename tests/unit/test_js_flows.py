"""Các kiểu viết mã JavaScript, TypeScript thường gặp và kết luận phải có."""
import pytest

HEAD = """const express = require('express');
const mysql = require('mysql2');
const fs = require('fs');
const path = require('path');
const { exec, execFile } = require('child_process');
const escapeHtml = require('escape-html');
const app = express();
const db = mysql.createConnection({});
const COLS = ['name', 'price'];
const BASE = path.resolve('data');
"""


def handler(code: str) -> str:
    return HEAD + "app.get('/x/:id', async (req, res) => {\n" + "\n".join("  " + x for x in code.strip().split("\n")) + "\n});\n"


CASES = {
    "nối SQL": ("db.query('SELECT * FROM t WHERE a=' + req.query.a);", [("sqli", "confirmed")]),
    "khuôn chuỗi": ("const { a } = req.query;\ndb.query(`SELECT * FROM t WHERE a='${a}'`);", [("sqli", "confirmed")]),
    "tham số": ("db.query('SELECT * FROM t WHERE a=?', [req.query.a]);", []),
    "Number()": ("const a = Number(req.params.id);\ndb.query(`SELECT * FROM t WHERE a=${a}`);", [("sqli", "safe")]),
    "parseInt": ("db.query(`SELECT * FROM t LIMIT ${parseInt(req.query.n, 10)}`);", [("sqli", "safe")]),
    "includes": ("const c = req.query.sort;\nif (!COLS.includes(c)) return res.status(400).end();\ndb.query(`SELECT * FROM t ORDER BY ${c}`);", [("sqli", "safe")]),
    "includes không dừng": ("const c = req.query.sort;\nif (!COLS.includes(c)) res.status(400);\ndb.query(`SELECT * FROM t ORDER BY ${c}`);", [("sqli", "confirmed")]),
    "indexOf": ("const c = req.query.sort;\nif (COLS.indexOf(c) === -1) return res.end();\ndb.query(`SELECT * FROM t ORDER BY ${c}`);", [("sqli", "safe")]),
    "regex test": ("const c = req.query.c;\nif (!/^[a-z_]+$/.test(c)) return res.end();\ndb.query(`SELECT ${c} FROM t`);", [("sqli", "safe")]),
    "regex không neo": ("const c = req.query.c;\nif (!/[a-z_]+/.test(c)) return res.end();\ndb.query(`SELECT ${c} FROM t`);", [("sqli", "undetermined")]),
    "typeof số": ("const c = req.body.c;\nif (typeof c !== 'number') return res.end();\ndb.query(`SELECT ${c} FROM t`);", [("sqli", "safe")]),
    "exec": ("exec('ping ' + req.query.h, (e, out) => res.json({ out }));", [("cmdi", "confirmed")]),
    "execFile": ("execFile('ping', [req.query.h], (e, out) => res.json({ out }));", []),
    "gửi HTML": ("res.send(`<p>${req.query.n}</p>`);", [("xss", "confirmed")]),
    "gửi HTML đã escape": ("res.send(`<p>${escapeHtml(req.query.n)}</p>`);", [("xss", "safe")]),
    "json": ("res.json({ n: req.query.n });", []),
    "send object": ("res.send({ n: req.query.n });", []),
    "text/plain": ("res.type('text/plain').send(req.query.n);", []),
    "đọc file": ("fs.readFile(path.join('data', req.query.f), 'utf8', (e, t) => res.json({ t }));", [("path", "confirmed")]),
    "sendFile có root": ("res.sendFile(req.query.f, { root: 'data' });", []),
    "sendFile": ("res.sendFile(path.join(BASE, req.params.id));", [("path", "confirmed")]),
    "startsWith đủ": ("const p = path.resolve(BASE, req.query.f);\nif (!p.startsWith(BASE + path.sep)) return res.status(403).end();\nres.sendFile(p);", [("path", "safe")]),
    "startsWith thiếu": ("const p = path.resolve(BASE, req.query.f);\nif (!p.startsWith(BASE)) return res.status(403).end();\nres.sendFile(p);", [("path", "undetermined")]),
    "path.relative": ("const p = path.resolve(BASE, req.query.f);\nif (path.relative(BASE, p).startsWith('..')) return res.status(403).end();\nres.sendFile(p);", [("path", "safe")]),
    "fetch": ("const r = await fetch(req.query.u);\nres.json(await r.json());", [("ssrf", "confirmed")]),
    "fetch máy chủ cố định": ("await fetch(`https://api.example.com/u/${req.params.id}`);\nres.end();", [("ssrf", "safe")]),
    "fetch kiểm hostname": ("const u = new URL(req.query.u);\nif (u.hostname !== 'api.example.com') return res.end();\nawait fetch(u);\nres.end();", [("ssrf", "safe")]),
    "eval": ("eval(req.query.e);\nres.end();", [("eval", "confirmed")]),
    "map rồi join": ("const w = Object.keys(req.query).map(k => `${k}='${req.query[k]}'`).join(' AND ');\ndb.query('SELECT * FROM t WHERE ' + w);", [("sqli", "confirmed")]),
}


@pytest.mark.parametrize("name", CASES)
def test_express(name, audit):
    code, want = CASES[name]
    assert sorted((f.rule, f.verdict) for f in audit({"app.js": handler(code)})) == sorted(want)


def test_own_escape_function(audit):
    out = audit({"app.js": handler("res.send('<p>' + esc(req.query.n) + '</p>');\nres.send('<p>' + bad(req.query.n) + '</p>');")
                 + "function esc(s) {\n  return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/\"/g, '&quot;').replace(/'/g, '&#39;');\n}\n"
                   "function bad(s) {\n  return String(s).replace(/script/g, '');\n}\n"})
    assert [f.verdict for f in sorted(out, key=lambda f: f.line)] == ["safe", "confirmed"]


def test_router_controller_and_middleware_order(audit):
    out = audit({
        "src/app.js": "import express from 'express';\nimport routes from './routes.js';\nimport { requireAuth } from './auth.js';\nconst app = express();\n"
                      "app.use(express.json());\napp.use('/api', requireAuth, routes);\nexport default app;\n",
        "src/auth.js": "export function requireAuth(req, res, next) {\n  if (!req.session.userId) return res.status(401).end();\n  next();\n}\n",
        "src/routes.js": "import { Router } from 'express';\nimport * as orders from './orders.js';\nconst router = Router();\n"
                         "router.get('/orders/:id', orders.show);\nrouter.get('/mine/:id', orders.mine);\nrouter.route('/find').get(orders.find);\nexport default router;\n",
        "src/orders.js": "import pool from './db.js';\n"
                         "export const show = async (req, res) => {\n  const { rows } = await pool.query('SELECT * FROM orders WHERE id = $1', [req.params.id]);\n  res.json(rows[0]);\n};\n"
                         "export const mine = async (req, res) => {\n  const { rows } = await pool.query('SELECT * FROM orders WHERE id = $1 AND user_id = $2', [req.params.id, req.session.userId]);\n  res.json(rows[0]);\n};\n"
                         "export async function find(req, res) {\n  const r = await pool.query(`SELECT * FROM orders WHERE note = '${req.query.n}'`);\n  res.json(r.rows);\n}\n",
        "src/db.js": "import pg from 'pg';\nexport default new pg.Pool();\n",
        "schema.sql": "CREATE TABLE orders(id int, user_id int, note text);",
    })
    got = sorted((f.line, f.rule, f.verdict, f.severity, f.route.path) for f in out)
    assert got == [(3, "idor", "confirmed", "high", "/api/orders/:id"), (7, "idor", "safe", "high", "/api/mine/:id"),
                   (11, "sqli", "confirmed", "high", "/api/find")]


def test_nestjs(audit):
    out = audit({
        "src/cats.controller.ts": "import { Controller, Get, Param, Query, UseGuards, ParseIntPipe } from '@nestjs/common';\nimport { CatsService } from './cats.service';\n"
                                  "import { AuthGuard } from './auth.guard';\n@Controller('cats')\nexport class CatsController {\n  constructor(private readonly cats: CatsService) {}\n"
                                  "  @Get(':id')\n  one(@Param('id', ParseIntPipe) id: number) {\n    return this.cats.byId(id);\n  }\n"
                                  "  @UseGuards(AuthGuard)\n  @Get()\n  find(@Query('n') n: string) {\n    return this.cats.byName(n);\n  }\n}\n",
        "src/cats.service.ts": "import { DataSource } from 'typeorm';\nexport class CatsService {\n  constructor(private ds: DataSource) {}\n"
                               "  byId(id: number) {\n    return this.ds.query(`SELECT * FROM cats WHERE id=${id}`);\n  }\n"
                               "  byName(n: string) {\n    return this.ds.query(`SELECT * FROM cats WHERE n='${n}'`);\n  }\n}\n",
        "src/auth.guard.ts": "export class AuthGuard {}\n",
    })
    assert sorted((f.line, f.rule, f.verdict, f.severity) for f in out) == [(5, "sqli", "safe", "critical"), (8, "sqli", "confirmed", "high")]


def test_mongoose_and_dom(audit):
    out = audit({
        "models/order.js": "const mongoose = require('mongoose');\nconst schema = new mongoose.Schema({ user: String, total: Number });\nmodule.exports = mongoose.model('Order', schema);\n",
        "app.js": "const app = require('express')();\nconst Order = require('./models/order');\nfunction auth(req, res, next) {\n  if (!req.user) return res.status(401).end();\n  next();\n}\n"
                  "app.get('/o/:id', auth, async (req, res) => {\n  res.json(await Order.findById(req.params.id));\n});\n"
                  "app.get('/m/:id', auth, async (req, res) => {\n  res.json(await Order.findOne({ _id: req.params.id, user: req.user.id }));\n});\n"
                  "app.get('/c/:id', auth, async (req, res) => {\n  const o = await Order.findById(req.params.id);\n  if (o.user !== req.user.id) return res.status(403).end();\n  res.json(o);\n});\n",
        "public/page.js": "const q = new URLSearchParams(location.search).get('q');\ndocument.getElementById('a').innerHTML = q;\ndocument.getElementById('b').textContent = q;\n",
    })
    assert sorted((f.rel, f.line, f.rule, f.verdict) for f in out) == [
        ("app.js", 8, "idor", "confirmed"), ("app.js", 11, "idor", "safe"), ("app.js", 14, "idor", "safe"), ("public/page.js", 2, "xss", "confirmed")]
