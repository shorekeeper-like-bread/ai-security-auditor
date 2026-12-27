"""Xem đơn hàng và hóa đơn."""
from flask import Blueprint, abort, jsonify

from auth import current_user_id, login_required
from db import get_db

bp = Blueprint("orders", __name__)


@bp.get("/orders/<int:order_id>")
@login_required
def get_order(order_id):
    order = get_db().execute(
        "SELECT id, item, status, total FROM orders WHERE id = ?",
        (order_id,),
    ).fetchone()
    if order is None:
        abort(404)
    return jsonify(dict(order))


@bp.get("/invoices/<int:invoice_id>")
@login_required
def get_invoice(invoice_id):
    invoice = get_db().execute(
        "SELECT id, order_id, amount FROM invoices WHERE id = ? AND user_id = ?",
        (invoice_id, current_user_id()),
    ).fetchone()
    if invoice is None:
        abort(404)
    return jsonify(dict(invoice))
