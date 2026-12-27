"""Lỗi trả về giao diện và các đoạn dùng chung giữa các API."""
from .config import SEVERITIES


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str, hint: str = ""):
        super().__init__(message)
        self.status, self.code, self.message, self.hint = status, code, message, hint


def found(row, what: str):
    if row is None:
        raise ApiError(404, "NOT_FOUND", f"Không tìm thấy {what}.", "Có thể mục này đã bị xóa. Hãy tải lại trang.")
    return row


SEVERITY_ORDER = "CASE severity " + " ".join(f"WHEN '{s}' THEN {i}" for i, s in enumerate(SEVERITIES)) + " END"
VERDICT_ORDER = "CASE verdict WHEN 'confirmed' THEN 0 WHEN 'needs_review' THEN 1 ELSE 2 END"
