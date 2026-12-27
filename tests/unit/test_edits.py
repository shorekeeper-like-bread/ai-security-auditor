from auditor.fix import edits
from auditor.intake import textio


def test_spans_become_unique_edits_and_reverse_in_any_order():
    text = '"""tài liệu"""\nimport re\n\na = 1\nx = f(a)\n\nb = 1\nx = f(a)\n'
    data = text.encode()
    second = data.rindex(b"f(a)")
    for eol, enc, bom in (("\n", "utf-8", b""), ("\r\n", "utf-8", b"\xef\xbb\xbf"), ("\r\n", "cp1258", b"")):
        body = text.replace("à", "a").replace("ệ", "ê")
        original = bom + body.replace("\n", eol).encode(enc)
        t = textio.decode(original)
        shift = len(t.text.encode()) - len(data)
        one = edits.from_spans("a.py", t.text, [(second + shift, second + shift + 4, "g(a)")])
        assert t.text.count(one[0]["old"]) == 1
        two = [{"file": "a.py", "kind": "ensure", "line": "import os", "mode": "py"}]
        three = [{"file": "a.py", "kind": "ensure", "line": "import os", "mode": "py"},
                 {"file": "a.py", "kind": "replace", "old": "a = 1\nx", "new": "a = 2\ny\nx"}]
        for order in ([0, 1, 2], [2, 1, 0], [1, 0, 2], [1, 2, 0]):
            raw, live = t.raw, []
            for i, e in enumerate((one, two, three)):
                raw = edits.apply(raw, t.eol, e, {x["line"] for y in live for x in y if x.get("added")})
                live.append(e)
            assert raw.count("import os") == 1 and "import re" + eol + "import os" in raw
            for i in order:
                e = (one, two, three)[i]
                live = [x for x in live if x is not e]
                raw = edits.reverse(raw, t.eol, e, {x["line"] for y in live for x in y if x["kind"] == "ensure" and x["added"]})
            assert t.encode(raw) == original


def test_conflict_when_user_edited_the_same_spot():
    e = [{"file": "a", "kind": "replace", "old": "x = 1", "new": "x = 2"}]
    raw = edits.apply("x = 1\n", "\n", e)
    try:
        edits.reverse(raw.replace("2", "3"), "\n", e)
    except edits.Conflict:
        return
    raise AssertionError("phải báo xung đột")


def test_diff_round_trip_rows():
    d = edits.unified("a.py", "a\nb\nc", "a\nB\nB2\nc")
    rows = edits.side_by_side(d)[0]["rows"]
    assert [(r["kind"], r["left"], r["right"]) for r in rows] == [("same", 1, 1), ("change", 2, 2), ("add", None, 3), ("same", 3, 4)]
    assert "No newline" in d and edits.changed_lines(d) == 2
    assert edits.side_by_side(edits.unified(".env.example", "", "A=\n", True))[0]["created"]


def test_import_position():
    for text, at in (("#!/usr/bin/env python\n# -*- x -*-\nimport a\nfrom b import (\n  c,\n)\nx = 1\n", "x = 1"), ('"""a\nb"""\nx = 1\n', "x = 1"), ("x = 1\n", "x = 1")):
        assert edits._insert_at(text, "py") == text.index(at)
    js = "// ghi chú\n'use strict';\nconst a = require('a');\nimport b from 'b';\n\nfoo();\n"
    assert edits._insert_at(js, "js") == js.index("\nfoo")
