"""Cửa hàng mẫu: cố ý có 5 lỗi bảo mật để thử AI Security Auditor. Không dùng cho sản phẩm thật."""
from flask import Flask

import auth
import db
import files
import orders
import users


def create_app(overrides=None):
    app = Flask(__name__)
    app.config.from_object("config")
    app.config.update(overrides or {})
    app.teardown_appcontext(db.close_db)
    for module in (auth, users, orders, files):
        app.register_blueprint(module.bp)
    return app


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=5000)
