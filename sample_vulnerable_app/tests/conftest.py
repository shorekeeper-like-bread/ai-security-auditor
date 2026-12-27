import secrets
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import create_app  # noqa: E402
from db import init_db  # noqa: E402

PASSWORDS = {1: secrets.token_hex(8), 2: secrets.token_hex(8)}


@pytest.fixture
def app(tmp_path):
    (tmp_path / "exports").mkdir()
    (tmp_path / "avatars").mkdir()
    (tmp_path / "exports" / "thang-11.csv").write_text("thang,doanh_thu\n11,128500000\n", encoding="utf-8")
    (tmp_path / "avatars" / "an.svg").write_text("<svg/>", encoding="utf-8")
    app = create_app({
        "TESTING": True, "SECRET_KEY": secrets.token_hex(16), "DATABASE": str(tmp_path / "shop.db"),
        "EXPORT_DIR": str(tmp_path / "exports"), "AVATAR_DIR": str(tmp_path / "avatars"),
    })
    with app.app_context():
        init_db(PASSWORDS)
    return app


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def an(client):
    """Trình duyệt đã đăng nhập bằng tài khoản của An."""
    assert client.post("/login", json={"name": "An", "password": PASSWORDS[1]}).status_code == 200
    return client
