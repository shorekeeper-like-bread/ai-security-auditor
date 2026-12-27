import { SEV, SOURCE, VERDICT, api, ask, busy, codeLines, copy, empty, failed, get, h, icon, loading, note, num, problem, sev, stream, term, toast, when } from "../core.js";
import { loadScan, setQuery, title } from "../app.js";
import { consent } from "./live.js";

const ROLE = { source: ["Đầu vào", "Source"], propagation: ["Trung gian"], guard: ["Lớp bảo vệ"], sink: ["Điểm nhạy cảm", "Sink"] };
const SECRETS = "secret";
const DECISION = { confirmed: "đúng là lỗi", false_positive: "báo động giả", accepted_risk: "chấp nhận rủi ro" };
const baseName = (p) => p.split("/").at(-1);

export async function show(root, { id, scan, query, alive }) {
  title(`Lỗ hổng của ${scan.project.name}`);
  const want = { verdict: query.get("verdict") ?? "confirmed", severity: query.get("severity") ?? "", owasp: query.get("owasp") ?? "", q: query.get("q") ?? "" };
  let items = [], next = null, open = query.get("f"), waiting = null, shown = 0;
  if (open && !query.has("verdict")) want.verdict = (await get("/findings/" + open).catch(() => null))?.verdict ?? "confirmed";

  const search = h("input", { type: "search", placeholder: "Tìm theo tên file hoặc loại lỗi", "aria-label": "Tìm", value: want.q, oninput: () => { clearTimeout(search.t); search.t = setTimeout(() => { want.q = search.value.trim(); load(); }, 250); } });
  const verdicts = h("div", { class: "verdicts" });
  const level = h("select", { "aria-label": "Mức độ", onchange: () => { want.severity = level.value; load(); } }, h("option", { value: "" }, "Mọi mức độ"), Object.entries(SEV).map(([k, v]) => h("option", { value: k }, v)));
  level.value = want.severity;
  const group = h("div", { class: "row sub" });
  const list = h("ul", { class: "items", "aria-label": "Danh sách phát hiện" });
  const detail = h("section", { class: "detail", "aria-live": "off" });
  const split = h("div", { class: "split" }, h("div", { class: "list" }, h("div", { class: "filters" }, search, verdicts, level, group), list), detail);
  root.replaceChildren(split);

  async function load(keep = false) {
    const q = new URLSearchParams(Object.entries(want).filter(([, v]) => v));
    if (!keep) list.replaceChildren(h("li", {}, loading()));
    try {
      const r = await get(`/scans/${id}/findings?${q}`);
      if (!alive()) return;
      items = r.items; next = r.next;
      verdicts.replaceChildren(...Object.entries(VERDICT).map(([k, name]) => h("button", { "aria-pressed": String(want.verdict === k), onclick: () => { want.verdict = k; open = null; load(); } }, name, h("span", { class: "num" }, num(r.totals[k])))));
      group.replaceChildren(want.owasp ? h("span", {}, `Chỉ nhóm OWASP ${want.owasp}. `, h("button", { class: "link", onclick: () => { want.owasp = ""; load(); } }, "Bỏ lọc")) : "");
      group.hidden = !want.owasp;
      draw();
      if (!open && items.length && matchMedia("(width >= 1100px)").matches) open = items[0].id;
      setQuery({ ...want, f: open });
      if (open) { if (!keep) await openItem(open); } else { split.classList.remove("picked"); detail.replaceChildren(empty(items.length ? "Chọn một phát hiện ở danh sách" : "Không có gì ở đây")); }
    } catch (e) { list.replaceChildren(h("li", {}, problem(e, () => load()))); }
  }
  function draw() {
    const none = want.q || want.severity || want.owasp ? "Không có mục nào khớp bộ lọc." : { confirmed: "Chưa xác minh được lỗi nào.", needs_review: "Không có mục nào cần xem xét.", false_positive: "Chưa lọc báo động giả nào." }[want.verdict];
    list.replaceChildren(...(items.length ? items.map((f) => h("li", {}, h("a", { href: `#/lo-hong/${id}?f=${f.id}`, "data-id": f.id, class: f.state === "fixed" ? "done" : null, "aria-current": f.id === open && "true",
      onclick: (e) => { if (e.ctrlKey || e.shiftKey || e.metaKey) return; e.preventDefault(); openItem(f.id); } },
      h("span", { class: f.state === "fixed" || f.verdict === "false_positive" ? "ok" : f.severity, title: f.state === "fixed" ? "Đã vá" : SEV[f.severity] }, icon(f.state === "fixed" || f.verdict === "false_positive" ? "ok" : f.severity)),
      h("span", { class: "title" }, f.title_vi, f.state === "fixed" && " (đã vá)", f.decision === "accepted_risk" && " (đã chấp nhận)"), h("span", { class: "where" }, `${f.path}:${f.start_line}`)))) : [h("li", {}, empty("", none))]));
    if (next) list.append(h("li", {}, h("button", { class: "plain", onclick: busy(async () => {
      const q = new URLSearchParams({ ...Object.fromEntries(Object.entries(want).filter(([, v]) => v)), cursor: next });
      const r = await get(`/scans/${id}/findings?${q}`); items.push(...r.items); next = r.next; draw();
    }) }, "Xem thêm")));
  }
  async function openItem(fid, quiet = false) {
    open = fid; const mine = ++shown;
    for (const a of list.querySelectorAll("a")) a.dataset.id === fid ? (a.setAttribute("aria-current", "true"), quiet || a.scrollIntoView({ block: "nearest" })) : a.removeAttribute("aria-current");
    split.classList.add("picked");
    setQuery({ ...want, f: fid });
    if (!quiet) detail.replaceChildren(loading());
    try {
      const f = await get("/findings/" + fid);
      if (mine !== shown || !alive()) return;
      detail.replaceChildren(render(f));
      if (!quiet) scrollTo(0, 0);
    } catch (e) { if (mine === shown) detail.replaceChildren(problem(e, () => openItem(fid))); }
  }

  // ---- việc chạy nền trên phát hiện đang mở ----
  function begin(kind, text) { waiting = { kind, fid: open, text, log: "" }; status(); }
  function status() {
    const box = detail.querySelector("[data-job]");
    if (!box) return;
    const mine = waiting?.fid === open;
    box.replaceChildren(mine ? h("div", { class: "row", role: "status" }, h("span", { class: "spin" }), waiting.text, h("span", { class: "sub" }, waiting.log)) : "");
    detail.querySelectorAll("[data-act]").forEach((b) => { b.disabled = Boolean(waiting) || b.dataset.act === "off"; });
  }
  function finish(message) { waiting = null; if (message) detail.dataset.last = ""; openItem(open, true); load(true); loadScan(id).then((x) => { scan = x; }).catch(() => {}); }
  const last = {};      // kết quả áp dụng gần nhất, hiện ngay tại chỗ
  const off = stream(id, scan.seq, async (e) => {
    const d = e.data;
    if (e.type === "log" && waiting) { waiting.log = d.text; status(); }
    else if (e.type === "patch.applied") {
      const r = d.recheck, t = d.tests;
      last[d.finding_id] = { kind: r.resolved && !r.new ? "ok" : "", text: [r.resolved ? "Đã vá. Phân tích lại không còn thấy lỗi này." : "Đã ghi bản vá, nhưng phân tích lại vẫn thấy lỗi này.", r.new > 0 && `Có ${r.new} phát hiện mới, hãy xem danh sách.`,
        r.score_after != null && `Điểm từ ${r.score_before} lên ${r.score_after}, hạng ${r.grade_after}.`, t && `Test của dự án: ${t.passed} đạt, ${t.failed} hỏng, không có test nào hỏng thêm.`].filter(Boolean).join(" ") };
      finish();
    } else if (e.type === "patch.rolled_back") { last[d.finding_id] = { kind: "", text: "Đã hoàn tác, mã trở lại như trước bản vá này." }; finish(); }
    else if (e.type === "patch.ready") { if (waiting?.kind === "patch") finish(); else if (d.finding_id === open && !waiting) openItem(open, true); }
    else if (e.type === "patch.failed" || e.type === "error") {
      const conflict = d.code === "ROLLBACK_CONFLICT" && d.patch_id;
      waiting = null;
      last[d.finding_id] = { kind: "bad", text: d.message };
      if (conflict) {
        const v = await ask("Đoạn đã vá vừa được sửa lại", [h("p", {}, d.message), h("p", {}, `Khôi phục sẽ đưa cả file ${d.file} về bản sao lưu trước khi vá.`)], [{ label: "Giữ nguyên", value: "" }, { label: "Khôi phục cả file", value: "ok", class: "danger" }]);
        if (v === "ok") { begin("rollback", "Đang khôi phục"); await api("POST", `/patches/${d.patch_id}/rollback`, { force: true }).catch(failed); return; }
      }
      finish();
    } else if (e.type === "finding.upsert") { if (waiting?.kind === "verify" && d.id === waiting.fid) finish(); else if (d.id === open && !waiting) openItem(open, true); if (!waiting) load(true); }
    else if (e.type === "consent" && waiting) {
      const fid = waiting.fid, kind = waiting.kind;
      if (await consent(scan, d)) {
        waiting = null; delete last[fid];
        run(kind, "Đang gửi lại cho AI", kind === "verify" ? `/findings/${fid}/verify` : `/findings/${fid}/patches`, kind === "verify" ? null : { origin: "ai" });
      }
    } else if (e.type === "done") load(true);
  });
  async function run(kind, text, path, body) {
    delete last[open];
    begin(kind, text);
    try { await api("POST", path, body); } catch (e) { waiting = null; status(); failed(e); }
  }

  // ---- chi tiết ----
  function render(f) {
    const safe = f.verdict === "false_positive", ai = f.static_proof.ai;
    const viewer = h("div", { class: "code" });
    const marks = f.steps.reduce((m, x) => (m.get(x.path) ?? m.set(x.path, new Set()).get(x.path)).add(x.line) && m, new Map());
    const at = async (step, btn) => {
      flow.querySelectorAll("button").forEach((b) => b.setAttribute("aria-pressed", String(b === btn)));
      try {
        const c = await get(`/scans/${id}/code?${new URLSearchParams({ path: step.path, start: Math.max(1, step.line - 60), end: step.line + 60 })}`);
        const pre = codeLines(c, marks.get(step.path), step.line);
        viewer.replaceChildren(h("div", { class: "cap" }, h("span", { class: "mono" }, step.path), h("span", { class: "sub" }, c.changed ? "File đã đổi sau lần quét, số dòng có thể lệch" : `${num(c.total)} dòng`)), pre);
        const row = pre.querySelector(".on");
        if (row) pre.scrollTop = row.offsetTop - pre.offsetTop - pre.clientHeight / 2 + 20;
      } catch (e) { viewer.replaceChildren(problem(e)); }
    };
    const flow = h("div", { class: "flow", role: "group", "aria-label": "Đường đi của dữ liệu" }, f.steps.flatMap((x, i) => {
      const btn = h("button", { class: x.role + (safe ? " safe" : ""), "aria-pressed": "false", onclick: () => at(x, btn) }, h("span", { class: "role" }, x.role === "guard" ? icon("shield") : "", ROLE[x.role][0]), h("code", {}, x.code), h("span", { class: "sub" }, `${baseName(x.path)}:${x.line}`));
      return [i > 0 && icon("arrow"), btn];
    }));
    const first = f.steps.findIndex((x) => x.role === (safe && f.steps.some((y) => y.role === "guard") ? "guard" : "sink"));
    queueMicrotask(() => at(f.steps[Math.max(0, first)], flow.querySelectorAll("button")[Math.max(0, first)]));

    const disagree = ai?.protection && f.static_verdict === "confirmed" && f.verdict === "needs_review";
    const opinion = ai && h("details", { open: disagree }, h("summary", {}, `Ý kiến của AI (${ai.model})`), h("div", { class: "stack tight" },
      ai.reason ? h("p", {}, ai.reason) : h("p", { class: "sub" }, ai.note),
      ai.protection && h("p", {}, "Lớp bảo vệ AI nêu: ", h("code", {}, ai.protection.code), ` tại ${ai.protection.file}:${ai.protection.line}. `, ai.protection_ok ? "Mã nguồn xác nhận điều này." : `Không được nhận: ${ai.refused}.`),
      ai.unknown?.length > 0 && h("p", {}, `Hàm chưa đọc được: ${ai.unknown.join(", ")}.`), ai.trusted === false && h("p", { class: "sub" }, "Model này chưa đạt bộ ca mẫu nên ý kiến chỉ để tham khảo, không ảnh hưởng kết luận.")));

    const res = last[f.id];
    return h("div", { class: "stack" },
      h("button", { class: "plain back", onclick: () => { split.classList.remove("picked"); open = null; setQuery(want); } }, icon("back"), "Danh sách"),
      h("div", { class: "stack tight" }, h("h2", {}, f.title_vi, f.qualname && !f.qualname.includes("<") && !f.qualname.includes("@") && ` trong ${f.qualname}()`),
        h("div", { class: "row" }, safe ? "" : sev(f.severity), h("span", { class: safe || f.state === "fixed" ? "ok" : null }, f.state === "fixed" ? "Đã vá" : VERDICT[f.verdict]), h("span", { class: "mono" }, `${f.path}:${f.start_line}`),
          h("span", { class: "sub" }, term(f.cwe, "CWE"), ", ", term("OWASP " + f.owasp, "OWASP"), f.rule_id === "idor" && [", ", term("IDOR")], f.route && `, ${f.method} ${f.route}`)),
        h("p", {}, f.reason_vi), h("p", { class: "sub" }, `Kết luận bởi ${SOURCE[f.verdict_source]}.`, f.detectors.length > 1 && " Semgrep cũng báo chỗ này.",
          f.triage && ` Bạn đánh dấu ${DECISION[f.triage.decision]} ngày ${when(f.triage.created_at)}: ${f.triage.note}`)),
      disagree && note("Phân tích tĩnh thấy lỗi, còn AI nêu một lớp bảo vệ có thật trong mã. Bạn hãy xem dòng đó và tự kết luận."),
      f.verdict === "needs_review" && !disagree && f.static_proof.unknown?.length > 0 && note(`Chưa đọc được hàm ${f.static_proof.unknown.join(", ")} nên không biết dữ liệu có được làm sạch ở đó hay không.`),
      !safe && h("dl", { class: "facts" }, h("dt", {}, "Nguyên nhân"), h("dd", {}, f.rule.cause), h("dt", {}, "Tác động"), h("dd", {}, f.rule.impact), h("dt", {}, "Cách sửa"), h("dd", {}, f.rule.fix)),
      opinion,
      h("section", { class: "stack tight" }, h("h3", {}, safe && f.steps.some((x) => x.role === "guard") ? "Vì sao an toàn" : "Đường đi của dữ liệu"), flow, viewer),
      h("div", { "data-job": true }), res && note(res.text, res.kind),
      !safe && patchBox(f), h("div", { class: "row" }, h("button", { onclick: () => mark(f) }, "Đánh dấu"),
        h("button", { "data-act": "verify", onclick: () => run("verify", "AI đang đọc lại", `/findings/${f.id}/verify`) }, "Nhờ AI xem lại"),
        h("a", { href: `#/ban-do/${id}?q=${encodeURIComponent(f.path)}` }, "Xem trên bản đồ")));
  }

  function patchBox(f) {
    const p = f.patches.find((x) => x.status === "applied") ?? f.patches[0];
    const tpl = h("button", { class: "primary", "data-act": "patch", onclick: () => run("patch", "Đang dựng bản vá", `/findings/${f.id}/patches`, { origin: "template" }) }, "Tạo bản vá");
    const ai = h("button", { "data-act": "patch", onclick: () => run("patch", "AI đang viết bản vá", `/findings/${f.id}/patches`, { origin: "ai" }) }, "Nhờ AI viết");
    if (!p) return f.state === "fixed" ? note("Lần phân tích gần nhất không còn thấy lỗi này.", "ok") : h("section", { class: "stack tight" }, h("h3", {}, "Bản vá"), h("p", { class: "sub" }, "Chưa có bản vá cho phát hiện này."), h("div", { class: "row" }, tpl, ai));
    const good = p.gate.filter((x) => x.ok).length, can = ["verified", "rolled_back"].includes(p.status), applied = p.status === "applied";
    const lines = p.files.reduce((n, x) => n + x.rows.filter((r) => ["change", "add", "del"].includes(r.kind)).length, 0);
    return h("section", { class: "stack tight" }, h("div", { class: "row between" }, h("h3", {}, applied ? "Bản vá đang áp dụng" : can ? "Bản vá" : "Gợi ý sửa, chưa đạt đủ bước kiểm"), h("span", { class: "sub" }, p.origin === "ai" ? "AI viết" : "Khuôn có sẵn", `, đạt ${good}/${p.gate.length} bước kiểm`)),
      h("p", {}, p.explanation_vi), p.files.map(diffTable),
      h("details", { open: !can && !applied }, h("summary", {}, "Các bước kiểm"), h("ul", { class: "gates" }, p.gate.map((g) => h("li", {}, h("span", { class: g.ok ? "ok" : "bad" }, icon(g.ok ? "ok" : "bad")), h("span", {}, g.name, g.detail && h("span", { class: "sub" }, `: ${g.detail}`)))))),
      p.test_code && h("details", {}, h("summary", {}, `Test kèm theo (${p.test_framework})`), h("div", { class: "stack tight" }, h("p", { class: "sub" }, "Dán vào bộ test của dự án để lỗi không quay lại. Ứng dụng không tự thêm file test."), h("pre", { class: "box", tabindex: 0 }, p.test_code), h("div", {}, h("button", { onclick: () => copy(p.test_code) }, icon("copy"), "Sao chép test")))),
      p.tests.length > 0 && h("details", {}, h("summary", {}, "Kết quả chạy test của dự án"), p.tests.toReversed().map((t) => h("div", { class: "stack tight" }, h("p", {}, `${t.phase === "before" ? "Trước" : "Sau"} khi vá: ${t.passed} đạt, ${t.failed} hỏng, ${(t.duration_ms / 1000).toLocaleString("vi-VN", { maximumFractionDigits: 1 })} giây`), h("pre", { class: "box", tabindex: 0 }, t.output_tail)))),
      h("div", { class: "row" },
        can && h("button", { class: "primary", "data-act": "apply", onclick: () => apply(f, p, lines) }, "Áp dụng an toàn"),
        applied && h("button", { "data-act": "rollback", onclick: () => run("rollback", "Đang hoàn tác", `/patches/${p.id}/rollback`, {}) }, "Hoàn tác"),
        h("button", { onclick: () => copy(p.diff) }, icon("copy"), "Sao chép bản vá"), !applied && ai, !applied && p.origin === "ai" && tpl));
  }
  function diffTable(file) {
    const half = (r, side) => {
      const has = side === "old" ? r.left : r.right, cls = r.kind === "same" ? "" : has ? (side === "old" ? "del" : "add") : "";
      return [h("td", { class: `no ${side === "new" ? "mid " : ""}${cls}` }, has ?? ""), h("td", { class: cls }, has ? r[side] : "")];
    };
    return h("div", { class: "diff" }, h("div", { class: "cap" }, h("span", { class: "mono" }, file.path), h("span", { class: "sub" }, file.created ? "File mới" : "Cũ bên trái, mới bên phải")),
      h("table", { "aria-label": `Thay đổi trong ${file.path}` }, h("colgroup", {}, ["46", "", "46", ""].map((w) => h("col", w ? { width: w } : null))),
        h("tbody", {}, file.rows.map((r) => r.kind === "gap" ? h("tr", { class: "gap" }, h("td", { colspan: 4 }, "Các dòng không đổi")) : h("tr", {}, half(r, "old"), half(r, "new"))))));
  }
  async function apply(f, p, lines) {
    const locked = ["zip", "git"].includes(scan.project.source_type);
    const box = h("input", { type: "checkbox", disabled: locked });
    const v = await ask("Áp dụng bản vá?", [
      h("p", {}, `Ứng dụng sẽ sửa ${lines} dòng trong ${p.files.map((x) => x.path).join(", ")}.`),
      f.rule_id === SECRETS && note("Đổi mã xong, khóa cũ vẫn nằm trong lịch sử Git. Hãy thu hồi khóa đó ở nhà cung cấp."),
      h("p", {}, "Bản sao của file gốc được lưu trước khi ghi, trong thư mục ", h("code", {}, `backups\\${p.id}`), " của dữ liệu ứng dụng. Bấm Hoàn tác để trả lại."),
      h("label", { class: "check" }, box, h("span", {}, "Chạy bộ test của dự án trên bản sao trước khi ghi", h("br"), h("span", { class: "sub" }, locked ? "Không dùng được với mã lấy từ ZIP hoặc Git, vì test là mã chạy thật trên máy bạn." : "Test là mã chạy thật trên máy bạn. Chỉ bật khi bạn tin dự án này."))),
    ], [{ label: "Để sau", value: "" }, { label: "Áp dụng", value: "ok", class: "primary" }]);
    if (v === "ok") run("apply", box.checked ? "Đang chạy test rồi áp dụng" : "Đang áp dụng", `/patches/${p.id}/apply`, { run_tests: box.checked });
  }
  async function mark(f) {
    const why = h("textarea", { "aria-label": "Lý do", placeholder: "Ví dụ: trang này chỉ dùng trong mạng nội bộ", required: true });
    const picks = Object.entries(DECISION).map(([k, t]) => h("label", { class: "check" }, h("input", { type: "radio", name: "decision", value: k, checked: k === (f.triage?.decision ?? "false_positive") }), t[0].toUpperCase() + t.slice(1)));
    why.value = f.triage?.note ?? "";
    let choice = "false_positive";
    const v = await ask("Kết luận của bạn", [picks, h("label", {}, "Lý do, để người sau hiểu"), why, h("p", { class: "sub" }, "Kết luận này được giữ qua các lần quét sau.")],
      [{ label: "Đóng", value: "" }, ...(f.triage ? [{ label: "Bỏ đánh dấu", value: "clear" }] : []), { label: "Lưu", value: "ok", class: "primary" }],
      (d) => d.querySelector("form").addEventListener("submit", (e) => {
        choice = d.querySelector("input[name=decision]:checked").value;
        if (e.submitter.value === "ok" && !why.value.trim()) { e.preventDefault(); why.focus(); toast("Cần ghi lý do, một câu ngắn là đủ."); }
      }));
    if (!v) return;
    try {
      const r = await api("POST", `/findings/${f.id}/triage`, v === "clear" ? { decision: null } : { decision: choice, note: why.value.trim() });
      if (r.verdict !== want.verdict) { want.verdict = r.verdict; await load(true); }
      openItem(f.id, true);
    } catch (e) { failed(e); }
  }

  const keys = (e) => {
    if (e.ctrlKey || e.metaKey || e.altKey || /INPUT|TEXTAREA|SELECT/.test(e.target.tagName) || document.querySelector("dialog[open]")) return;
    if (e.key === "/") { e.preventDefault(); search.focus(); }
    const step = { j: 1, k: -1 }[e.key.toLowerCase()];
    if (!step || !items.length) return;
    const i = items.findIndex((x) => x.id === open);
    openItem(items[Math.max(0, Math.min(items.length - 1, i + step))].id);
  };
  addEventListener("keydown", keys);
  await load();
  return () => { off(); removeEventListener("keydown", keys); };
}
