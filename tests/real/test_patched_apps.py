"""Bản vá Java, C# và Sequelize chạy thật: yêu cầu bình thường trả y như bản gốc, giá trị có dấu nháy hay ../ được xử lý đúng."""
import shutil

import pytest

from tests.real import apps

SAME = [("name", {"q": "an"}), ("name", {"q": "không có"}), ("like", {"q": "a"}), ("like", {"q": "%"}), ("id", {"q": "2"}),
        ("two", {"q": "an", "price": "1"}), ("two", {"q": "an", "price": "3"}), ("page", {"q": "gioi.txt"}), ("page", {"q": "thieu.txt"}),
        ("add", {"q": "Phở"}), ("name", {"q": "Phở"})]
QUOTE = [("name", {"q": "o'neil"}, "o'neil;"), ("like", {"q": "o'n"}, "o'neil;"), ("two", {"q": "o'neil", "price": "2"}, "Bánh mì;Phở;"),
         ("add", {"q": "L'an"}, "1"), ("name", {"q": "L'an"}, "L'an;")]

APPS = {
    "java": (apps.java, "Shop.java", {"authn"}, all((apps.JDK, apps.JDBC, apps.TOMCAT))),
    "csharp": (apps.csharp, "ShopController.cs", set(), bool(apps.DOTNET and apps.SQLITE_NET)),
    "spring": (apps.spring, "ItemController.java", {"authn"}, all((apps.JDK, apps.JDBC, apps.TOMCAT, apps.SPRING))),
    "sequelize": (apps.sequelize, "shop.js", {"authn"}, bool(apps.NODE and apps.NODE_MODULES)),
}


@pytest.mark.parametrize("lang", APPS)
def test_ban_va_chay_that(tmp_path, lang):
    start, name, known, ready = APPS[lang]
    if not ready:
        pytest.skip("máy không có đủ công cụ để chạy " + lang)
    old, new = tmp_path / "goc", tmp_path / "va"
    for d in (old, new):
        (d / "src").mkdir(parents=True)
        shutil.copy(apps.HERE / name, d / "src")
    left = apps.patch_all(new / "src")
    print((new / "src" / name).read_text(encoding="utf-8"))
    assert {rule for rule, _ in left} <= known, left
    with start(old) as before, start(new) as after:
        for kind, q in SAME:
            a, b = before(kind, **q), after(kind, **q)
            assert a.status_code == b.status_code and a.status_code in (200, 404), (kind, q, a.text, b.text)
            assert a.status_code == 404 or a.text == b.text, (kind, q)          # trang 404 của ASP.NET có mã theo dõi khác nhau mỗi lần
        for kind, q, want in QUOTE:
            assert before(kind, **q).status_code == 500, (kind, q)          # bản gốc hỏng vì dấu nháy: đúng là chỗ có lỗi
            r = after(kind, **q)
            assert (r.status_code, r.text) == (200, want), (kind, q)
        assert "bí mật" in before("page", q="../ngoai.txt").text
        r = after("page", q="../ngoai.txt")
        assert r.status_code >= 400 and "bí mật" not in r.text
        if lang == "csharp":
            assert before("echo", q="trong").text == after("echo", q="trong").text != ""
        if lang != "java":
            assert after("hello", q="a & <b>").text == "<p>Chào a &amp; &lt;b&gt;</p>"
