// Phần dùng chung: dựng phần tử, gọi API, WebSocket, hộp thoại, chú giải. Chữ luôn chèn bằng textContent.
const TOKEN = document.querySelector('meta[name="aisec-token"]').content;
export const VERSION = document.querySelector('meta[name="aisec-version"]').content;

export function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props ?? {})) {
    if (v == null || v === false) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "class") el.className = v;
    else if (k === "value" || k === "checked" || k === "disabled") el[k] = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  el.append(...kids.flat(3).filter((x) => x != null && x !== false && x !== ""));
  return el;
}

const NS = "http://www.w3.org/2000/svg";
export function s(tag, props, ...kids) {
  const el = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(props ?? {})) k.startsWith("on") ? el.addEventListener(k.slice(2), v) : el.setAttribute(k, v);
  el.append(...kids.flat());
  return el;
}

const ICONS = {
  scan: "M4 8V5a1 1 0 0 1 1-1h3M16 4h3a1 1 0 0 1 1 1v3M20 16v3a1 1 0 0 1-1 1h-3M8 20H5a1 1 0 0 1-1-1v-3M7 12h10",
  chart: "M4 20h16M7 16v-5M12 16V6M17 16v-8",
  bug: "M12 3 4 6v6c0 5 3.500 7.500 8 9 4.500-1.500 8-4 8-9V6zM12 8v5M12 16.200v.1",
  map: "M6 8a2 2 0 1 0 0-4 2 2 0 0 0 0 4zM18 10a2 2 0 1 0 0-4 2 2 0 0 0 0 4zM9 20a2 2 0 1 0 0-4 2 2 0 0 0 0 4zM8 6.300l8 1.400M6.600 8l1.900 8M16.600 9.500l-6.200 7",
  clock: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM12 7v5l3 2",
  gear: "M4 7h9M17 7h3M4 17h3M11 17h9M15 9a2 2 0 1 0 0-4 2 2 0 0 0 0 4zM9 19a2 2 0 1 0 0-4 2 2 0 0 0 0 4z",
  critical: "M8.300 3h7.400L21 8.300v7.400L15.700 21H8.300L3 15.700V8.300zM12 8v5M12 16.200v.1",
  high: "M12 4 2.500 20h19zM12 10v4.500M12 17.200v.1",
  medium: "M12 3l9 9-9 9-9-9zM12 8.500v4M12 15.500v.1",
  low: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM12 11v5M12 8v.1",
  ok: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM8 12.200l2.800 2.800L16 9.500",
  bad: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM9 9l6 6M15 9l-6 6",
  wait: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18z",
  shield: "M12 3 4 6v6c0 5 3.500 7.500 8 9 4.500-1.500 8-4 8-9V6zM8.500 12l2.500 2.500 4.500-5",
  send: "M12 19V5M6 11l6-6 6 6",
  arrow: "M5 12h14M13 6l6 6-6 6",
  back: "M19 12H5M11 6l-6 6 6 6",
  folder: "M3 7a1 1 0 0 1 1-1h5l2 2h9a1 1 0 0 1 1 1v9a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1z",
  copy: "M9 9h11v11H9zM5 15H4V4h11v1",
  close: "M6 6l12 12M18 6 6 18",
};
export const icon = (name) => s("svg", { class: "i", viewBox: "0 0 24 24", "aria-hidden": "true" }, s("path", { d: ICONS[name] }));

export const SEV = { critical: "Nghiêm trọng", high: "Cao", medium: "Trung bình", low: "Thấp" };
export const VERDICT = { confirmed: "Đã xác minh", needs_review: "Cần xem xét", false_positive: "Báo động giả" };
export const SOURCE = { static: "phân tích tĩnh", ai: "AI", "static+ai": "phân tích tĩnh và AI", human: "bạn" };
export const MODE = { quick: "Quét nhanh", standard: "Kiểm toán chuẩn", deep: "Kiểm toán sâu" };
export const STATUS = { queued: "Đang chờ", running: "Đang quét", done: "Xong", partial: "Xong một phần", cancelled: "Đã hủy", failed: "Hỏng" };
export const PLACE = { local: "trên máy này", lan: "máy khác trong mạng", external: "ngoài internet" };
export const sev = (k) => h("span", { class: "sev " + k }, icon(k), SEV[k]);

// ---- định dạng ----
export const num = (n) => Number(n ?? 0).toLocaleString("vi-VN");
export const when = (iso) => iso ? new Date(iso).toLocaleString("vi-VN", { day: "2-digit", month: "2-digit", year: "numeric", hour: "2-digit", minute: "2-digit" }) : "";
export const clock = (iso) => new Date(iso).toLocaleTimeString("vi-VN", { hour12: false });
export function span(sec) {
  sec = Math.max(1, Math.round(sec));
  return sec < 90 ? `${sec} giây` : `${Math.round(sec / 60)} phút`;
}
export const size = (b) => b < 1e6 ? `${Math.max(b ? 1 : 0, Math.round(b / 1e3))} KB` : b < 1e9 ? `${(b / 1e6).toFixed(1)} MB` : `${(b / 1e9).toFixed(2)} GB`;

// ---- API ----
export class ApiError extends Error {
  constructor(e, status) { super(e.message); this.code = e.code; this.hint = e.hint ?? ""; this.status = status; }
}
export async function call(method, path, body) {
  const raw = body instanceof FormData;
  let r;
  try {
    r = await fetch("/api" + path, { method, headers: { "X-Aisec-Token": TOKEN, ...(body && !raw ? { "Content-Type": "application/json" } : {}) },
      body: body ? (raw ? body : JSON.stringify(body)) : undefined });
  } catch {
    throw new ApiError({ code: "OFFLINE", message: "Không gọi được ứng dụng.", hint: "Kiểm tra cửa sổ run.bat còn mở không." }, 0);
  }
  if (r.ok) return r;
  const data = await r.json().catch(() => null);
  if (r.status === 403 && data?.error?.code === "FORBIDDEN") data.error.hint = "Ứng dụng đã khởi động lại. Tải lại trang này (F5).";
  throw new ApiError(data?.error ?? { code: "HTTP", message: `Máy chủ trả lỗi ${r.status}.` }, r.status);
}
export const api = async (method, path, body) => (await call(method, path, body)).json();
export const get = (path) => api("GET", path);

export async function download(path, name) {
  const url = URL.createObjectURL(await (await call("GET", path)).blob());
  h("a", { href: url, download: name }).click();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

// ---- luồng sự kiện của một lần quét ----
export function stream(scanId, after, onEvent, onLink = () => {}) {
  let sock, timer, poll, wait = 500, fails = 0, closed = false;
  const take = (e) => { if (e.seq > after) { after = e.seq; onEvent(e); } };
  function open() {
    if (closed) return;
    sock = new WebSocket(`ws://${location.host}/ws/scans/${scanId}?after=${after}`);
    sock.onopen = () => sock.send(JSON.stringify({ token: TOKEN }));
    sock.onmessage = (m) => {
      const e = JSON.parse(m.data);
      if (e.type === "ping") return;
      wait = 500; fails = 0; clearInterval(poll); poll = null; onLink(true);
      if (e.type !== "snapshot") take(e);
    };
    sock.onclose = (e) => {
      if (closed) return;
      onLink(false);
      fails += 1;
      if (fails >= 3 && !poll) poll = setInterval(ask, 2000);
      timer = setTimeout(open, poll ? 30_000 : wait);
      wait = Math.min(wait * 2, 8000);
    };
  }
  async function ask() {
    try { (await get(`/scans/${scanId}/events?after=${after}`)).forEach(take); onLink(true); } catch { onLink(false); }
  }
  open();
  return () => { closed = true; clearTimeout(timer); clearInterval(poll); sock?.close(); };
}

// ---- thông báo, hộp thoại, chú giải ----
export function toast(text) {
  const el = h("div", { class: "toast" }, text);
  document.getElementById("toasts").append(el);
  setTimeout(() => el.remove(), 5000);
}
export async function copy(text) {
  try { await navigator.clipboard.writeText(text); toast("Đã sao chép."); } catch { toast("Trình duyệt không cho sao chép. Hãy bôi đen rồi nhấn Ctrl+C."); }
}
export const failed = (e) => toast([e.message, e.hint].filter(Boolean).join(" "));
export const busy = (fn) => async (ev) => {        // khóa nút trong lúc chạy, báo lỗi nếu hỏng
  const b = ev.currentTarget;
  b.disabled = true;
  try { await fn(ev); } catch (e) { failed(e); } finally { b.disabled = false; }
};

/** Mở hộp thoại. actions: [{label, value, class}]. Trả value của nút đã bấm, "" nếu đóng bằng Esc. */
export function ask(title, body, actions, setup = () => {}) {
  return new Promise((done) => {
    const head = h("h1", { id: "dlg-title" }, title);
    const foot = h("form", { method: "dialog", class: "foot" }, actions.map((a, i) => h("button", { value: a.value, class: a.class, autofocus: i === 0 }, a.label)));
    const d = h("dialog", { "aria-labelledby": "dlg-title" }, head, h("div", { class: "body" }, body), foot);
    d.addEventListener("close", () => { done(d.returnValue); d.remove(); });
    document.body.append(d);
    setup(d);
    d.showModal();
  });
}

const tip = document.getElementById("tip");
let hide;
export function hint(el, content) {
  const show = () => {
    clearTimeout(hide);
    const text = typeof content === "function" ? content() : content;
    tip.replaceChildren(...[text].flat());
    if (!tip.matches(":popover-open")) tip.showPopover();
    const r = el.getBoundingClientRect(), t = tip.getBoundingClientRect();
    tip.style.left = Math.max(8, Math.min(innerWidth - t.width - 8, r.left + r.width / 2 - t.width / 2)) + "px";
    tip.style.top = (r.top > t.height + 12 ? r.top - t.height - 6 : r.bottom + 6) + "px";
  };
  const gone = () => { hide = setTimeout(() => tip.matches(":popover-open") && tip.hidePopover(), 120); };
  el.addEventListener("pointerenter", show); el.addEventListener("focus", show);
  el.addEventListener("pointerleave", gone); el.addEventListener("blur", gone);
  return el;
}
tip.addEventListener("pointerenter", () => clearTimeout(hide));
tip.addEventListener("pointerleave", () => tip.matches(":popover-open") && tip.hidePopover());
addEventListener("keydown", (e) => { if (e.key === "Escape" && tip.matches(":popover-open")) tip.hidePopover(); });

const TERMS = {
  Source: "Nơi dữ liệu từ bên ngoài đi vào, ví dụ tham số trên địa chỉ web.",
  Sink: "Lệnh sẽ gây hại nếu nhận dữ liệu chưa được kiểm, ví dụ câu SQL.",
  IDOR: "Người dùng đổi mã trên địa chỉ là xem được dữ liệu của người khác.",
  CWE: "Bảng phân loại điểm yếu phần mềm dùng chung trên thế giới.",
  OWASP: "Danh sách 10 nhóm rủi ro ứng dụng web phổ biến nhất, bản 2025.",
};
let termNo = 0;
export function term(text, key = text) {
  const id = "t" + ++termNo;
  return h("span", {}, hint(h("span", { class: "term", tabindex: 0, "aria-describedby": id }, text), TERMS[key]), h("span", { id, hidden: true }, TERMS[key]));
}

export const note = (text, kind = "", ...more) => h("div", { class: "note " + kind }, icon(kind === "ok" ? "ok" : kind === "bad" ? "bad" : "high"), h("div", { class: "stack tight grow" }, h("p", {}, text), more));
export const problem = (e, retry) => note(e.message, "bad", e.hint && h("p", { class: "sub" }, e.hint), retry && h("div", {}, h("button", { onclick: retry }, "Thử lại")));
export const loading = (text = "Đang tải") => h("div", { class: "empty", role: "status" }, h("span", { class: "spin" }), text);
export const empty = (title, text, ...more) => h("div", { class: "empty" }, h("h2", {}, title), text && h("p", {}, text), more);

/** Khung mã: lines là danh sách dòng, mỗi dòng gồm [lớp màu, chữ]. */
export function codeLines(data, marks = new Set(), on = 0) {
  return h("pre", { tabindex: 0, "aria-label": `Mã nguồn ${data.path}` }, data.lines.map((line, i) => {
    const no = data.start + i;
    return h("div", { class: [marks.has(no) && "hot", no === on && "on"].filter(Boolean).join(" ") || null, "data-no": no },
      h("span", { class: "no" }, String(no)), h("span", {}, line.length ? line.map(([c, t]) => c ? h("span", { class: c }, t) : t) : " "));
  }));
}

export async function openReport(scanId, name, format) {
  if (format === "print") {
    const tab = window.open("about:blank", "_blank");
    const { url } = await api("POST", `/scans/${scanId}/print`);
    if (tab) { tab.opener = null; tab.location = url; } else toast("Trình duyệt đã chặn thẻ mới. Hãy cho phép rồi bấm lại.");
    return;
  }
  await download(`/scans/${scanId}/report?format=${format}`, `bao-cao-${name.replace(/[\\/:*?"<>|\s]+/g, "-")}.${format}`);
}
