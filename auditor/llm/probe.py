"""Đo model trước khi tin: 8 ca mẫu có đáp án. Model yếu chỉ được viết giải thích, không được đổi nhãn."""
import json
import time
from pathlib import Path

from .. import db
from ..index.project import Project
from ..intake.walker import Walk
from ..scan.engine import analyze
from ..verify.static import judge
from .base import Config

NEED = 7


def cases() -> list[dict]:
    return json.loads(Path(__file__).with_name("probe_cases.json").read_text(encoding="utf-8"))


def open_case(case: dict):
    p = Project("", {}, Walk()).overlay({rel: text.encode() for rel, text in case["files"].items()})
    engine = analyze(p)
    return engine, next(f for f in judge(engine) if f.rule == case["rule"] and f.line == case["line"])


def label(answer: dict, checked) -> str:
    if checked.protection:
        return "safe"
    if answer["source_untrusted"] == "yes" and answer["reaches_sink"] == "yes" and answer["protection"] is None and not checked.unknown:
        return "vulnerable"
    return "unknown"


def run(adapter, on_case=lambda i, n, ok, name: None, stop=lambda: False) -> dict:
    from ..verify.agent import ask
    good, blind, fatal, start, todo = 0, [], "", time.monotonic(), cases()
    for i, case in enumerate(todo, 1):
        if stop():
            break
        engine, f = open_case(case)
        r = ask(adapter, engine, f)
        if r.fatal:
            fatal = r.fatal
            break
        got = label(r.answer, r.checked) if r.answer else "none"
        good += got in case["want"]
        if "vulnerable" in case["want"] and got == "safe":
            blind.append(case["name"])
        on_case(i, len(todo), got in case["want"], case["name"])
    return {"score": good, "total": len(todo), "blind": blind, "trusted": good >= NEED and not blind, "at": db.now(), "fatal": fatal,
            "seconds": round(time.monotonic() - start, 1)}


def key(c: Config) -> dict:
    return {"provider": c.provider, "base_url": c.base_url, "model": c.model}


def known(conn, c: Config) -> dict | None:
    got = db.get_setting(conn, "ai_probe")
    return got if got and got.get("key") == key(c) else None


def remember(conn, c: Config, result: dict) -> dict:
    result = {**result, "key": key(c)}
    db.set_setting(conn, "ai_probe", result)
    return result
