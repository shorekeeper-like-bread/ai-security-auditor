"""Kết nối cơ sở dữ liệu và dữ liệu ban đầu."""
import sqlite3
from pathlib import Path

from flask import current_app, g
from werkzeug.security import generate_password_hash


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
    return g.db


def close_db(_error=None):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def init_db(passwords):
    """Tạo bảng và vài bản ghi mẫu. Mật khẩu do người gọi truyền vào."""
    conn = get_db()
    conn.executescript(Path(__file__).with_name("schema.sql").read_text(encoding="utf-8"))
    people = [(1, "An", "Hà Nội"), (2, "Bình", "Đà Nẵng")]
    conn.executemany("INSERT OR IGNORE INTO users(id, name, city, password_hash) VALUES(?, ?, ?, ?)",
                     [(uid, name, city, generate_password_hash(passwords[uid])) for uid, name, city in people])
    conn.executemany("INSERT OR IGNORE INTO orders(id, user_id, item, status, total) VALUES(?, ?, ?, ?, ?)",
                     [(1, 1, "Bàn phím", "paid", 850000), (2, 1, "Chuột", "new", 320000), (3, 2, "Màn hình", "paid", 4200000)])
    conn.executemany("INSERT OR IGNORE INTO invoices(id, user_id, order_id, amount) VALUES(?, ?, ?, ?)",
                     [(1, 1, 1, 850000), (2, 2, 3, 4200000)])
    conn.commit()
