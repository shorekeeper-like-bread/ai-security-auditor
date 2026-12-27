"""Ghép kết luận tĩnh với điều AI chứng minh được thành nhãn cuối."""
from .gate import Checked


def merge(static: str, answer: dict, c: Checked) -> tuple[str, str]:
    """(nhãn, nguồn kết luận)"""
    if static == "confirmed":
        return ("needs_review" if c.protection else "confirmed"), "static+ai"
    if c.protection:
        return "false_positive", "ai"
    if answer["source_untrusted"] == "yes" and c.source and answer["reaches_sink"] == "yes" and answer["protection"] is None and not c.unknown:
        return "confirmed", "ai"
    return "needs_review", "static+ai"
