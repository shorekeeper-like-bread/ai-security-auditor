"""Đăng nhập bằng phiên làm việc."""
from functools import wraps

from flask import Blueprint, abort, jsonify, request, session
from werkzeug.security import check_password_hash

from db import get_db

bp = Blueprint("auth", __name__)


def current_user_id():
    return session.get("user_id")


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if current_user_id() is None:
            abort(401)
        return view(*args, **kwargs)
    return wrapped


@bp.post("/login")
def login():
    data = request.get_json()
    user = get_db().execute("SELECT id, password_hash FROM users WHERE name = ?", (data["name"],)).fetchone()
    if user is None or not check_password_hash(user["password_hash"], data["password"]):
        abort(401)
    session["user_id"] = user["id"]
    return jsonify(ok=True)
