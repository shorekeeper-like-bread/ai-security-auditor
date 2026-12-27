"""Tìm người dùng và lọc đơn hàng."""
from flask import Blueprint, jsonify, request

from auth import current_user_id, login_required
from db import get_db

bp = Blueprint("users", __name__)
ORDER_COLUMNS = "id, item, status, total"


@bp.get("/users/search")
def search_users():
    keyword = request.args.get("q", "")
    sql = "SELECT id, name, city FROM users WHERE name LIKE '%" + keyword + "%' ORDER BY id"
    rows = get_db().execute(sql).fetchall()
    return jsonify([dict(row) for row in rows])


@bp.get("/orders/by-status")
@login_required
def orders_by_status():
    status = request.args.get("status", "new")
    rows = get_db().execute(
        f"SELECT {ORDER_COLUMNS} FROM orders WHERE user_id = ? AND status = ? ORDER BY id",
        (current_user_id(), status),
    ).fetchall()
    return jsonify([dict(row) for row in rows])
