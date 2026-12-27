"""Nhờ AI xem từng phát hiện và viết bản vá. AI chỉ nêu sự kiện; mã kiểm bằng chứng rồi mới đổi nhãn."""
import hashlib
import json
import time
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from .. import db
from ..config import AI_CONTEXT_TOKENS, AI_MAX_LINES_PER_FINDING, AI_MAX_TOKENS_PER_FINDING, AI_SCAN_FINDINGS, AI_SCAN_TOKENS
from ..llm import base, probe
from ..llm.base import LLMError, estimate
from ..scan import catalog
from . import context_pack, gate, verdict
from .tools import SPECS, Tools

_DIR = Path(__file__).with_name("prompts")
ANSWER_TOKENS = 1200


@lru_cache(maxsize=None)
def prompt(name: str) -> tuple[str, dict]:
    return (_DIR / f"{name}.md").read_text(encoding="utf-8"), json.loads((_DIR / f"{name}.schema.json").read_text(encoding="utf-8"))


@dataclass
class Result:
    answer: dict | None = None
    checked: gate.Checked | None = None
    status: str = "error"           # ok, rejected, error, skipped
    note: str = ""
    steps: int = 0
    tokens_in: int = 0
    tokens_out: int = 0
    ms: int = 0
    slices: list = field(default_factory=list)
    shallow: bool = False           # model không dùng được tool
    fatal: str = ""                 # lỗi khiến không thể hỏi tiếp các phát hiện khác


def valid(answer, schema: dict) -> str:
    """Kiểm câu trả lời theo phần JSON Schema mà ta dùng. Trả lỗi đầu tiên, rỗng là đúng."""
    if "anyOf" in schema:
        errs = [valid(answer, s) for s in schema["anyOf"]]
        return "" if "" in errs else errs[-1]
    if "enum" in schema:
        return "" if answer in schema["enum"] else f"{answer!r} is not one of {schema['enum']}"
    kind = schema.get("type")
    want = {"object": dict, "array": list, "string": str, "integer": int, "null": type(None), "boolean": bool}[kind]
    if not isinstance(answer, want) or kind == "integer" and isinstance(answer, bool):
        return f"expected {kind}"
    if kind == "object":
        for k in schema.get("required", ()):
            if k not in answer:
                return f"missing {k}"
        for k, v in answer.items():
            if k not in schema["properties"]:
                return f"unexpected {k}"
            if err := valid(v, schema["properties"][k]):
                return f"{k}: {err}"
    if kind == "array":
        for v in answer:
            if err := valid(v, schema["items"]):
                return err
    return ""


def parse(text: str, schema: dict) -> tuple[dict | None, str]:
    text = text.strip().removeprefix("```json").removeprefix("```").removesuffix("```").strip()
    try:
        out = json.loads(text[text.index("{"):text.rindex("}") + 1])
    except ValueError:
        return None, "the reply is not JSON"
    err = valid(out, schema)
    return (None, err) if err else (out, "")


class Talk:
    """Một cuộc trao đổi chỉ nối thêm, có trần số bước và số token."""

    def __init__(self, adapter, system: str, first: str, res: Result):
        self.a, self.system, self.res = adapter, system, res
        self.messages = [{"role": "user", "content": first}]
        self.size = estimate(system) + estimate(first)

    def room(self) -> bool:
        ceiling = self.a.c.num_ctx - ANSWER_TOKENS if self.a.c.place != "external" else 100_000
        return self.size < ceiling and self.res.tokens_in + self.res.tokens_out < AI_MAX_TOKENS_PER_FINDING and self.res.steps < self.a.c.max_steps

    def say(self, schema=None, tools=None, max_tokens=ANSWER_TOKENS):
        self.res.steps += 1
        r = self.a.chat(self.system, self.messages, schema, tools, max_tokens)
        self.res.tokens_in += r.tokens_in
        self.res.tokens_out += r.tokens_out
        if self.a.c.provider == "ollama" and r.tokens_in and r.tokens_in >= self.a.c.num_ctx - 8:
            raise LLMError("bad", "Model bị cắt mất phần đầu của mã vì ngữ cảnh quá nhỏ.")
        self.messages.append({"role": "assistant", "raw": r.raw})
        self.size += r.tokens_out + 20
        return r

    def add(self, role: str, content: str, **kw) -> None:
        self.messages.append({"role": role, "content": content, **kw})
        self.size += estimate(content) + 20


def ask(adapter, engine, f) -> Result:
    """Hỏi AI về một phát hiện, trả sự kiện đã qua cổng kiểm."""
    res, start = Result(), time.monotonic()
    system, schema = prompt("verify")
    text, res.slices = context_pack.build(engine, f, AI_CONTEXT_TOKENS)
    talk = Talk(adapter, system, text, res)
    kit = Tools(engine, AI_MAX_LINES_PER_FINDING - sum(s["end"] - s["start"] + 1 for s in res.slices))
    tools = SPECS if f.proof.get("unknown") or not any(s[0] == "source" for s in f.steps) else None
    wrong = retried = 0
    try:
        while talk.room():
            try:
                r = talk.say(schema if not tools or adapter.tools_with_schema else None, tools)
            except LLMError as e:
                if e.kind != "bad" or not tools:
                    raise
                tools = None            # model nhỏ viết lan man khi không bị ép khuôn: hỏi lại, lần này có khuôn
                continue
            if r.calls:
                for c in r.calls:
                    out = kit.run(c.name, c.args) if c.args is not None else "error: arguments are not valid JSON"
                    wrong += out.startswith("error:")
                    talk.add("tool", out[:12_000], id=c.id, name=c.name)
                if wrong >= 2 or res.steps >= adapter.c.max_steps - 1 or kit.left <= 0:
                    res.shallow, tools = wrong >= 2, None
                continue
            answer, err = parse(r.text, schema)
            if answer is None:
                if tools:               # đã đọc đủ: hỏi lại với khuôn JSON
                    tools = None
                    talk.add("user", "Now give the final answer as JSON.")
                    continue
                if retried:
                    break
                retried = 1
                talk.add("user", f"Your reply was not usable: {err}. Send the corrected JSON object.")
                continue
            checked = gate.check(engine, f, answer)
            if checked.ok:
                res.answer, res.checked, res.status = answer, checked, "ok"
                break
            res.status, res.note = "rejected", "Trích dẫn của AI không khớp mã nguồn."
            if retried:
                break
            retried = 1
            talk.add("user", "These citations are wrong:\n" + "\n".join(checked.errors) + "\nCopy file, line and code exactly as shown and send the whole JSON again.")
        else:
            res.note = res.note or "Chạm giới hạn số bước hoặc số token cho một phát hiện."
    except LLMError as e:
        res.note = str(e)
        res.status = "skipped" if e.kind == "refused" else "error"
        res.fatal = str(e) if e.kind in ("offline", "auth", "model", "busy") else ""
    if res.status == "error" and not res.note:
        res.note = "AI trả lời không đúng khuôn yêu cầu."
    res.slices += kit.sent
    res.ms = int((time.monotonic() - start) * 1000)
    return res


# ================= trong một lần quét =================
def open_adapter(run):
    """(bộ nối, lý do không dùng được). Mã chỉ được gửi ra khỏi máy khi người dùng đã đồng ý cho đúng dự án và máy chủ."""
    c = base.config(run.conn)
    if c.place != "local":
        row = run.conn.execute("SELECT 1 FROM consents WHERE project_id=? AND host=?", (run.project["id"], c.host)).fetchone()
        if run.project["offline_only"] or not row:
            return None, c, f"Cần bạn đồng ý trước khi gửi mã tới {c.host}."
    return base.connect(c), c, ""


def ready(run, engine, items) -> tuple[object, bool, str]:
    """Mở bộ nối và đo model nếu chưa đo. Trả (bộ nối, có tin được không, lý do dừng)."""
    try:
        adapter, c, why = open_adapter(run)
        if why:
            slices = [s for _, f in items for s in context_pack.build(engine, f, AI_CONTEXT_TOKENS)[1]]
            run.ev.emit("consent", host=c.host, provider=c.provider, place=c.place, retention=base.PROVIDERS[c.provider]["retention"],
                        slices=join_slices(slices))
            return None, False, why
        got = probe.known(run.conn, c)
        if got is None:
            run.ev.log(f"Lần đầu dùng {c.model}: đang đo độ chính xác bằng 8 ca mẫu")
            if c.provider == "ollama" and c.model not in adapter.models():
                raise LLMError("model", f"Ollama chưa có model {c.model}. Mở cửa sổ lệnh và gõ: ollama pull {c.model}")
            got = probe.run(adapter, lambda i, n, ok, name: run.ev.log(f"Ca mẫu {i}/{n}: {'đúng' if ok else 'sai'}"), run.ev.stop_ai.is_set)
            if got["fatal"]:
                return None, False, got["fatal"]
            if not run.ev.stop_ai.is_set():
                probe.remember(run.conn, c, got)
        if run.ev.stop_ai.is_set():
            return None, False, "Bạn đã dừng AI."
        if not got["trusted"]:
            run.degrade(f"{c.model} đạt {got['score']}/{got['total']} ca mẫu nên AI chỉ viết giải thích, không đổi kết luận")
        return adapter, got["trusted"], ""
    except LLMError as e:
        return None, False, str(e)


def loaded_context(adapter) -> int | None:
    try:
        return adapter.context()
    except LLMError:
        return None


def join_slices(slices: list[dict]) -> list[dict]:
    out: list[dict] = []
    for s in sorted(slices, key=lambda s: (s["file"], s["start"])):
        if out and out[-1]["file"] == s["file"] and s["start"] <= out[-1]["end"] + 1:
            out[-1]["end"] = max(out[-1]["end"], s["end"])
        else:
            out.append(dict(s))
    return out


def review(run, engine, items: list, fresh: bool = False) -> tuple[int, str]:
    """Hỏi AI lần lượt từng phát hiện. Trả (số đã xem, lý do còn dở)."""
    if not items:
        return 0, ""
    adapter, trusted, why = ready(run, engine, items)
    if adapter is None:
        return 0, why
    c = adapter.c
    system, _ = prompt("verify")
    queue, done, spent, reason = list(items), 0, 0, ""
    left_out = max(0, len(queue) - AI_SCAN_FINDINGS)
    queue = queue[:AI_SCAN_FINDINGS]
    total, start = len(queue), time.monotonic()
    names = {}
    with ThreadPoolExecutor(1 if c.place != "external" else 3) as pool:
        going = {}
        while queue or going:
            while queue and len(going) < pool._max_workers and not reason:
                fid, f = queue.pop(0)
                text, _ = context_pack.build(engine, f, AI_CONTEXT_TOKENS)
                key = hashlib.sha256("|".join((c.provider, c.model, str(c.num_ctx), system, text)).encode("utf-8", "replace")).hexdigest()
                names[fid] = f
                old = None if fresh else run.conn.execute("SELECT response FROM ai_cache WHERE key=?", (key,)).fetchone()
                if old:
                    answer = json.loads(old[0])
                    checked = gate.check(engine, f, answer)
                    if checked.ok:
                        keep(run, fid, f, Result(answer, checked, "ok", "Dùng lại câu trả lời đã nhớ."), c, trusted, cached=True)
                        done += 1
                        continue
                what = f"hàm {f.qual}()" if f.qual and "<" not in f.qual and "@" not in f.qual else "mã"
                run.ev.log(f"Đang đọc {what} tại {f.rel}:{f.line} để kiểm tra: {f.title[:1].lower()}{f.title[1:]}", finding_id=fid, file=f.rel, line=f.line)
                going[pool.submit(ask, adapter, engine, f)] = (fid, key)
            if not going:
                break
            for fut in wait(going, timeout=1, return_when=FIRST_COMPLETED).done:
                fid, key = going.pop(fut)
                r = fut.result()
                if not done and c.provider == "ollama" and (real := loaded_context(adapter)) and real < c.num_ctx:
                    run.degrade(f"Ollama chỉ nạp {c.model} với ngữ cảnh {real} token, nhỏ hơn mức {c.num_ctx} đã đặt")
                    c.num_ctx = real
                spent += r.tokens_in + r.tokens_out
                if r.fatal:
                    reason = reason or r.fatal
                    continue
                if r.status == "ok":
                    run.conn.execute("INSERT OR REPLACE INTO ai_cache(key,response,created_at) VALUES(?,?,?)", (key, db.dumps(r.answer), db.now()))
                keep(run, fid, names[fid], r, c, trusted)
                done += 1
                each = (time.monotonic() - start) / done
                run.ev.progress(50 + 40 * done / total, each * (total - done))
                run.ev.emit("review", done=done, total=total)
                if r.shallow:
                    run.degrade(f"{c.model} gọi công cụ không đúng nên chỉ đọc phần mã đã chọn sẵn")
            if run.ev.stop_ai.is_set() and not reason:
                reason = "Bạn đã dừng AI."
            if spent > AI_SCAN_TOKENS and queue and not reason:
                reason = "Đã dùng hết hạn mức token cho một lần quét."
    if not reason and left_out:
        reason = f"Mỗi lượt AI xem tối đa {AI_SCAN_FINDINGS} phát hiện, còn {left_out} phát hiện chưa xem."
    return done, reason


def keep(run, fid: str, f, r: Result, c, trusted: bool, cached: bool = False) -> None:
    """Lưu ý kiến của AI và nhãn mới."""
    row = run.conn.execute("SELECT static_proof, verdict_source FROM findings WHERE id=?", (fid,)).fetchone()
    proof = json.loads(row["static_proof"])
    now, source = None, "static"
    if r.status == "ok":
        proof["ai"] = {"model": c.model, "reason": r.answer["reason_vi"], "source_untrusted": r.answer["source_untrusted"],
                       "reaches_sink": r.answer["reaches_sink"], "protection": r.checked.protection or r.answer["protection"],
                       "protection_ok": r.checked.protection is not None, "refused": r.checked.claimed, "unknown": r.checked.unknown, "trusted": trusted}
        now, source = verdict.merge(f.verdict, r.answer, r.checked) if trusted else (None, "static")
    else:
        proof["ai"] = {"model": c.model, "note": r.note}
    if now:
        reason = proof["ai"]["reason"] if source == "ai" else f.reason
        proof["machine"] = {"verdict": now, "source": source, "reason": reason}
    with db.tx(run.conn):
        run.conn.execute("UPDATE findings SET ai_status=?, static_proof=? WHERE id=?", (r.status, db.dumps(proof), fid))
        if now and row["verdict_source"] != "human":
            run.conn.execute("UPDATE findings SET verdict=?, verdict_source=?, reason_vi=? WHERE id=?", (now, source, reason, fid))
        if not cached:
            log_run(run, fid, "verify", r, c, {"errors": r.checked.errors if r.checked else [], "note": r.note})
    label = {"confirmed": "đã xác minh", "needs_review": "cần xem xét", "false_positive": "báo động giả"}
    run.ev.log(f"AI đã xem {f.rel}:{f.line}: {label.get(now) or r.note or 'giữ kết luận của phân tích tĩnh'}", "info" if r.status == "ok" else "warn", finding_id=fid)
    run.ev.emit("finding.upsert", id=fid)


def log_run(run, fid: str, purpose: str, r: Result, c, extra: dict) -> None:
    run.conn.execute("INSERT INTO ai_runs(scan_id,finding_id,purpose,provider,model,host,steps,tokens_in,tokens_out,duration_ms,status,gate,sent_slices,created_at) "
                     "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (run.scan_id, fid, purpose, c.provider, c.model, c.host, r.steps, r.tokens_in, r.tokens_out,
                                                            r.ms, r.status, db.dumps(extra), db.dumps(join_slices(r.slices)), db.now()))
    run.conn.execute("UPDATE scans SET tokens_in=tokens_in+?, tokens_out=tokens_out+? WHERE id=?", (r.tokens_in, r.tokens_out, run.scan_id))


# ================= bản vá =================
def write_patch(run, engine, base_findings: list, f, fid: str, loud: bool = False) -> bool:
    """AI viết bản vá, cổng kiểm quyết định có được áp dụng hay chỉ là gợi ý."""
    from ..fix import gate as fixgate
    from ..fix.apply import PatchError, save, shared_lines
    if "builtin" not in f.detectors:
        if loud:
            raise PatchError("NO_GATE", "Chỉ Semgrep báo chỗ này nên phần mềm không kiểm được bản vá có hết lỗi hay không. Hãy sửa tay theo hướng dẫn.")
        return False
    try:
        adapter, c, why = open_adapter(run)
    except LLMError as e:
        adapter, c, why = None, None, str(e)
    if adapter is None:
        if loud:
            if c is not None:
                ready(run, engine, [(fid, f)])      # phát lời mời đồng ý
            raise PatchError("NO_AI", why)
        return False
    system, schema = prompt("patch")
    res, start = Result(), time.monotonic()
    code, res.slices = context_pack.build(engine, f, AI_CONTEXT_TOKENS)
    rule = catalog.rule(f.rule)
    talk = Talk(adapter, system, f"{code}\n<fix_direction>\n{rule['fix']}\n</fix_direction>\nWrite explanation_vi and notes_vi in Vietnamese.", res)
    run.ev.log(f"AI đang viết bản vá cho {f.title.lower()} tại {f.rel}:{f.line}", finding_id=fid)
    allowed = {s["file"] for s in res.slices}
    best = None
    try:
        for _ in range(2):
            answer, err = parse(talk.say(schema, None, 2400).text, schema)
            if answer is None:
                problem = f"the reply was not usable: {err}"
            elif not answer["edits"]:
                res.status, res.note = "ok", answer["notes_vi"] or "AI cho rằng chỗ này cần người quyết định."
                break
            else:
                edits = [{"file": e["file"], "kind": "replace", "old": e["old"].replace("\r\n", "\n"), "new": e["new"].replace("\r\n", "\n")} for e in answer["edits"]]
                bad = next((e["file"] for e in edits if e["file"] not in engine.p.files), None)
                if bad:
                    problem = f"{bad} is not an indexed file"
                else:
                    trial = fixgate.trial(engine.p, base_findings, f, edits, shared_lines(run.conn, run.scan_id), allowed)
                    best = answer, edits, trial
                    res.status = "ok"
                    if trial.ok:
                        break
                    problem = "; ".join(f"{x['name']}: {x['detail']}" for x in trial.checks if not x["ok"])
            if not talk.room():
                break
            talk.add("user", f"The fix was checked by a program and failed: {problem}. Send a corrected answer.")
    except LLMError as e:
        res.status, res.note = "error", str(e)
    res.ms = int((time.monotonic() - start) * 1000)
    log_run(run, fid, "patch", res, c, {"note": res.note, "checks": best[2].checks if best else []})
    if best is None:
        if loud:
            raise PatchError("NO_PATCH", res.note or "AI chưa viết được bản vá dùng được cho chỗ này.")
        return False
    answer, edits, trial = best
    test = answer["test"] or {}
    note = " ".join(x for x in (answer["explanation_vi"], answer["notes_vi"]) if x)
    pid = save(run.conn, fid, "ai", edits, trial, note, test.get("code"), test.get("framework"))
    run.ev.emit("patch.ready", patch_id=pid, finding_id=fid)
    return trial.ok
