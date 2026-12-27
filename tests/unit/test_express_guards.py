"""Lớp bảo vệ của Express: chỉ tính là có đăng nhập khi nó thật sự chặn được người ngoài và thật sự nằm trên đường đó."""
import pytest

from auditor.index.project import load
from auditor.scan.engine import analyze
from auditor.verify.static import judge

HEAD = """const express = require('express');
const jwt = require('jsonwebtoken');
const expressJwt = require('express-jwt');
const app = express();
const attachAuthUser = () => (req, res, next) => { const t = req.cookies.token; if (t) jwt.verify(t, KEY, (e, d) => { req.who = d; }); next(); };
const requireAuth = (req, res, next) => { if (!req.cookies.token) return res.status(401).end(); next(); };
const requireLogin = (req, res, next) => { if (!req.who) return next(new Error('no')); next(); };
const isAuthorized = () => expressJwt({ secret: KEY });
"""
TAIL = "\napp.post('/api/users', (req, res) => { res.json(db.save(req.body)); });\n"


APP = """const express = require('express');
const { Sequelize } = require('sequelize');
const app = express();
const Card = sequelize.define('Card', { UserId: DataTypes.INTEGER });
const own = () => (req, res, next) => { try { req.body.UserId = users.tokenMap[jwtFrom(req)].data.id; next(); } catch (e) { res.status(401).end(); } };
const store = { authenticatedUsers: { map: {}, get(t) { return this.map[t]; } }, products: { map: {}, get(t) { return this.map[t]; } } };
const seen = () => (req, res, next) => { if (!req.cookies.token) return res.status(401).end(); req.body.UserId = req.query.who; next(); };
"""


@pytest.mark.parametrize("line, rules", [
    # mã người dùng do middleware lấy từ token: đúng là của người đang đăng nhập
    ("app.get('/a', own(), async (req, res) => { res.json(await Card.findAll({ where: { UserId: req.body.UserId } })); });", set()),
    ("app.get('/a', own(), async (req, res) => { res.json(await Card.findOne({ where: { id: req.params.id, UserId: req.body.UserId } })); });", set()),
    # trường khác, đường không có middleware, hoặc middleware chép từ yêu cầu: vẫn là dữ liệu người ngoài
    ("app.get('/a', own(), async (req, res) => { res.json(await Card.findOne({ where: { id: req.body.CardId } })); });", {"idor"}),
    ("app.get('/a', seen(), async (req, res) => { res.json(await Card.findOne({ where: { id: req.body.UserId } })); });", {"idor"}),
    ("app.post('/login/:id', async (req, res) => { res.json(await Card.findOne({ where: { id: req.params.id } })); });", {"idor?"}),
    ("app.post('/register/:id', own(), async (req, res) => { res.json(await Card.findOne({ where: { id: req.params.id } })); });", {"idor"}),
    # kho người đang đăng nhập
    ("app.post('/a', async (req, res, next) => { const me = store.authenticatedUsers.get(req.cookies.token); if (!me) { next(new Error('x')); return; } "
     "await Card.create({ UserId: me.data.id }); res.end(); });\napp.post('/b', own(), async (req, res) => { await Card.create({ x: 1 }); res.end(); });", set()),
    ("app.post('/a', async (req, res, next) => { const me = store.products.get(req.cookies.token); if (!me) { next(new Error('x')); return; } "
     "await Card.create({ UserId: me.data.id }); res.end(); });\napp.post('/b', own(), async (req, res) => { await Card.create({ x: 1 }); res.end(); });", {"authn"}),
])
def test_danh_tinh_tu_token(tmp_path, line, rules):
    (tmp_path / "app.js").write_text(APP + line, encoding="utf-8")
    assert {f.rule + ("?" if f.verdict == "undetermined" else "") for f in judge(analyze(load(str(tmp_path)))) if f.verdict != "safe"} == rules


@pytest.mark.parametrize("use, auth", [
    ("app.use((req, res, next) => { res.setHeader('Permissions-Policy', 'payment=(self)'); next(); });", False),
    ("app.use((req, res, next) => { log('login auth jwt'); next(); });", False),
    ("app.use(attachAuthUser());", False),
    ("app.use('/api/user', requireAuth);", False),
    ("app.use(['/admin', '/me'], requireAuth);", False),
    (r"app.use(/^\/admin/, requireAuth);", False),
    ("app.use(requireAuth);", True),
    ("app.use(requireLogin);", True),
    ("app.use(isAuthorized());", True),
    ("app.use('/api', requireAuth);", True),
    ("app.use('/api/', requireAuth);", True),
    ("app.use('/api/users', requireAuth);", True),
    ("app.use(['/admin', '/api'], requireAuth);", True),
    (r"app.use(/^\/api/, requireAuth);", True),
    ("app.use((req, res, next) => { if (!req.isAuthenticated()) return res.redirect('/'); next(); });", True),
    ("app.use((req, res, next) => { if (!req.user) return res.sendStatus(401); next(); });", True),
])
@pytest.mark.parametrize("wrap", ["%s", "function configure(app) {\n const other = (req, res) => { if (!req.user) res.status(401).end(); };\n%s\n}\nconfigure(app);\n"])
def test_lop_bao_ve(tmp_path, use, auth, wrap):
    (tmp_path / "app.js").write_text(HEAD + wrap % (use + TAIL), encoding="utf-8")
    [route] = [r for r in analyze(load(str(tmp_path))).routes if r.path == "/api/users"]
    assert bool(route.auth) is auth, route.guards
    assert not route.admin


def test_loi_dang_nhap_chi_dung_file_dang_ky(tmp_path):
    """Hàm xử lý ở file khác: lỗi phải chỉ vào dòng đăng ký đường dẫn, không ghép tên file này với số dòng của file kia."""
    (tmp_path / "save.js").write_text("const Card = sequelize.define('Card', { UserId: DataTypes.INTEGER });\\nexports.save = () => async (req, res) => { await Card.create({ x: 1 }); res.end(); };\n", encoding="utf-8")
    (tmp_path / "app.js").write_text(APP + "const h = require('./save');\napp.post('/b', own(), h.save());\napp.post('/a', h.save());\n", encoding="utf-8")
    (tmp_path / "views.py").write_text("def save():\n    db.session.add(Card(x=1))\n    db.session.commit()\n    return 'ok'\n", encoding="utf-8")
    (tmp_path / "web.py").write_text("from flask import Flask\nimport views\n\n\n\n\n\napp = Flask(__name__)\n"
                                     "app.add_url_rule('/p', view_func=views.save, methods=['POST'])\n", encoding="utf-8")
    found = [f for f in judge(analyze(load(str(tmp_path)))) if f.rule == "authn"]
    assert {(f.rel, (tmp_path / f.rel).read_text(encoding="utf-8").splitlines()[f.line - 1][:21]) for f in found} == {
        ("app.js", "app.post('/a', h.save"), ("web.py", "app.add_url_rule('/p'")}
