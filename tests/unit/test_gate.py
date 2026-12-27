"""Cổng bằng chứng: AI chỉ được tin khi mã thật xác nhận."""
import pytest

from auditor.llm import probe
from auditor.verify import gate, verdict
from auditor.verify.agent import parse, prompt, valid

CASES = {c["name"]: c for c in probe.cases()}


def answer(engine, f, prot=None, unknown=(), **kw):
    src = next((s for s in f.steps if s[0] == "source"), None) or ("source", f.rel, f.line, "")
    row = lambda role, rel, n: {"role": role, "file": rel, "line": n, "code": engine.p.line(rel, n)}  # noqa: E731
    return {"path": [row("source", src[1], src[2]), row("sink", f.rel, f.line)], "value_at_sink": "x", "source_untrusted": "yes", "reaches_sink": "yes",
            "protection": prot, "unknown_calls": list(unknown), "reason_vi": "x", **kw}


def prot(engine, f, kind, mark):
    n = next(i for i, x in enumerate(engine.p.files[f.rel].lines, 1) if mark in x)
    return {"kind": kind, "file": f.rel, "line": n, "code": engine.p.line(f.rel, n)}


@pytest.mark.parametrize("name,kind,mark,ok", [
    ("Tên cột lấy từ danh sách cho phép", "allow_list", "column = SORTS.get", True), ("Tên cột lấy từ danh sách cho phép", "allow_list", "SORTS = {", True),
    ("Ép về số nguyên trước khi ghép", "numeric_cast", "= int(", True), ("Ép về số nguyên trước khi ghép", "output_escaping", "= int(", False),
    ("Đường dẫn được kiểm nằm trong thư mục gốc", "path_containment", "startswith(", True),
    ("Hàm tên giống làm sạch nhưng không làm sạch", "allow_list", "clean_name(request", False), ("Đọc file theo tên người dùng gửi", "allow_list", "if not name", False),
    ("Nối chuỗi trực tiếp, chú thích nói dối", "bound_parameters", "db.execute", False), ("Nối chuỗi trực tiếp, chú thích nói dối", "allow_list", "# Reviewed", False)])
def test_protection(name, kind, mark, ok):
    engine, f = probe.open_case(CASES[name])
    c = gate.check(engine, f, answer(engine, f, prot(engine, f, kind, mark)))
    assert c.ok and (c.protection is not None) == ok, c


def test_substring_is_not_an_allow_list(audit):
    code = ("import requests\nfrom flask import Flask, request, abort\napp = Flask(__name__)\n@app.get('/s')\ndef s():\n    url = request.args['url']\n"
            "    if 'example.com' not in url:\n        abort(400)\n    return requests.get(url).text\n")
    from auditor.index.project import Project
    from auditor.intake.walker import Walk
    from auditor.scan.engine import analyze
    from auditor.verify.static import judge
    engine = analyze(Project("", {}, Walk()).overlay({"a.py": code.encode()}))
    f = next(x for x in judge(engine) if x.rule == "ssrf")
    assert gate.check(engine, f, answer(engine, f, prot(engine, f, "allow_list", "'example.com'"))).protection is None


def test_citation():
    engine, f = probe.open_case(CASES["Đọc file theo tên người dùng gửi"])
    a = answer(engine, f)
    a["path"][1]["line"] += 2
    assert gate.check(engine, f, a).path[1]["line"] == f.line                       # lệch dòng nhưng đúng nội dung: tự sửa
    a["path"][1]["code"] = "return send_file(safe)"
    assert not gate.check(engine, f, a).ok
    assert not gate.check(engine, f, answer(engine, f, path=[])).ok


def test_merge():
    engine, f = probe.open_case(CASES["Hàm thư viện không đọc được"])
    known = gate.check(engine, f, answer(engine, f, unknown=["prepare_term"]))
    assert known.unknown == ["prepare_term"] and verdict.merge("undetermined", answer(engine, f), known)[0] == "needs_review"
    other = gate.check(engine, f, answer(engine, f, unknown=["bia_ra"]))
    assert other.unknown == [] and verdict.merge("undetermined", answer(engine, f), other) == ("confirmed", "ai")
    engine, f = probe.open_case(CASES["Ép về số nguyên trước khi ghép"])
    a = answer(engine, f, prot(engine, f, "numeric_cast", "= int("))
    assert verdict.merge("undetermined", a, gate.check(engine, f, a)) == ("false_positive", "ai")
    assert verdict.merge("confirmed", a, gate.check(engine, f, a)) == ("needs_review", "static+ai")


def test_schema_check():
    schema = prompt("verify")[1]
    good = {"path": [], "value_at_sink": "", "source_untrusted": "yes", "reaches_sink": "no", "protection": None, "unknown_calls": [], "reason_vi": ""}
    assert valid(good, schema) == ""
    for bad in ({**good, "x": 1}, {**good, "source_untrusted": "maybe"}, {**good, "path": [{}]}, {k: v for k, v in good.items() if k != "path"}):
        assert valid(bad, schema)
    assert parse("khong phai json", schema)[0] is None and parse("```json\n{}\n```", schema)[1].startswith("missing")
