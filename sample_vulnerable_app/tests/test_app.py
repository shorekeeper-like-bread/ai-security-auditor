"""Kiểm thử nghiệp vụ: phải xanh cả trước và sau khi vá lỗi bảo mật."""


def test_search_finds_user(client):
    assert client.get("/users/search?q=An").get_json() == [{"id": 1, "name": "An", "city": "Hà Nội"}]


def test_search_without_keyword_lists_everyone(client):
    assert [u["name"] for u in client.get("/users/search").get_json()] == ["An", "Bình"]


def test_orders_need_login(client):
    assert client.get("/orders/1").status_code == 401


def test_owner_sees_order_and_invoice(an):
    assert an.get("/orders/1").get_json()["item"] == "Bàn phím"
    assert an.get("/invoices/1").get_json()["amount"] == 850000


def test_orders_by_status(an):
    assert [o["id"] for o in an.get("/orders/by-status?status=paid").get_json()] == [1]


def test_export_and_avatar(an):
    assert an.get("/export?name=thang-11.csv").get_data(as_text=True).startswith("thang,doanh_thu")
    assert an.get("/export?name=khong-co.csv").status_code == 404
    assert an.get("/avatars/an.svg").status_code == 200
