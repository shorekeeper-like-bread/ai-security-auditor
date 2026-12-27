"""Tải báo cáo và ảnh đại diện."""
import os
from pathlib import Path

from flask import Blueprint, Response, abort, current_app, request, send_file

from auth import login_required

bp = Blueprint("files", __name__)


@bp.get("/export")
@login_required
def export_report():
    name = request.args.get("name", "")
    path = os.path.join(current_app.config["EXPORT_DIR"], name)
    if not os.path.isfile(path):
        abort(404)
    with open(path, encoding="utf-8") as report:
        return Response(report.read(), mimetype="text/csv")


@bp.get("/avatars/<path:name>")
def avatar(name):
    base = Path(current_app.config["AVATAR_DIR"]).resolve()
    target = (base / name).resolve()
    if not target.is_relative_to(base) or not target.is_file():
        abort(404)
    return send_file(target)
