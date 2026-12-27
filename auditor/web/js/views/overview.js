import { SEV, SOURCE, api, busy, empty, get, h, hint, icon, note, num, s, term, when } from "../core.js";
import { go, title } from "../app.js";

export async function show(root, { id }) {
  const d = await get(`/scans/${id}/summary`), scan = d.scan, now = scan.now, cov = scan.coverage;
  title(`Tổng quan ${scan.project.name}`);
  if (["queued", "running"].includes(scan.status) && !Object.values(now.confirmed).some(Boolean) && !scan.finished_at)
    return void root.replaceChildren(empty("Đang quét", "Kết quả sẽ hiện ở đây khi có.", h("a", { class: "btn primary", href: "#/quet/" + id }, "Xem tiến trình")));
  if (["failed", "cancelled"].includes(scan.status))
    return void root.replaceChildren(empty(scan.status === "failed" ? "Lần quét này bị hỏng" : "Lần quét này đã bị hủy", scan.error, h("a", { class: "btn primary", href: "#/moi" }, "Kiểm toán mới")));

  const list = (q) => `#/lo-hong/${id}?${new URLSearchParams(q)}`;
  const total = Object.values(now.confirmed).reduce((a, b) => a + b, 0), filtered = Object.values(now.filtered).reduce((a, b) => a + b, 0);
  const cap = now.capped_by && `Tối đa hạng ${now.grade} khi còn lỗi mức ${SEV[now.capped_by].toLowerCase()}.`;
  const change = scan.score != null && now.score != null && scan.score !== now.score && `Lúc quét là ${scan.score}.`;
  const grade = now.enough
    ? h("div", { class: "card grade" }, h("div", { class: "letter" }, now.grade), h("div", { class: "num" }, h("b", {}, now.score), "/100 điểm"), h("div", { class: "sub" }, cap || change || (total ? "Vá lỗi nặng trước để tăng hạng." : "Không còn lỗi đã xác minh.")))
    : h("div", { class: "card" }, h("h2", {}, "Chưa chấm điểm"), h("p", { class: "sub" }, "Phân tích được dưới 80% số file nên điểm sẽ không đáng tin."));
  const figures = h("div", { class: "figures" }, grade,
    Object.entries(SEV).map(([k, name]) => h("a", { class: "card fig", href: list({ severity: k, verdict: "confirmed" }) }, h("span", { class: "sev " + (now.confirmed[k] ? k : "sub") }, icon(k), name), h("span", { class: "big num" }, now.confirmed[k]))),
    h("div", { class: "card fig" }, h("a", { href: list({ verdict: "false_positive" }) }, `${num(filtered)} báo động giả đã lọc`),
      h("span", { class: "sub" }, Object.entries(now.filtered).map(([k, n]) => `${n} do ${SOURCE[k]}`).join(", ") || "Chưa lọc mục nào"), h("a", { href: list({ verdict: "needs_review" }) }, `${num(now.review)} mục cần bạn xem xét`),
      now.fixed > 0 && h("span", { class: "ok" }, `${num(now.fixed)} lỗi đã vá`), now.accepted > 0 && h("span", { class: "sub" }, `${num(now.accepted)} rủi ro đã chấp nhận`)));

  const missed = d.skipped.length;
  const coverage = h("details", {}, h("summary", {}, `Đã phân tích ${num(cov.analyzed_files)}/${num(cov.source_files)} file`),
    h("p", { class: "sub" }, cov.languages.map((x) => `${x.name}: ${num(x.files)} file${x.level === "B" ? " (theo dõi trong từng hàm)" : ""}`).join(", ") + `. ${num(cov.functions)} hàm, ${num(cov.lines)} dòng.`),
    missed ? h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "File"), h("th", {}, "Lý do"))), h("tbody", {}, d.skipped.map((f) => h("tr", {}, h("td", { class: "mono" }, f.path), h("td", {}, f.skip_reason || "chỉ đọc được một phần"))))) : h("p", { class: "sub" }, "Không bỏ sót file mã nguồn nào."),
    cov.skipped_dirs.length > 0 && h("p", { class: "sub" }, "Thư mục không quét: " + cov.skipped_dirs.map(([x, why]) => `${x} (${why})`).slice(0, 30).join(", ")));

  const bars = (rows, max) => h("div", { class: "bars" }, rows.map((r) => {
    const bar = h("span", { class: "bar" });
    bar.style.width = `${100 * r.value / max}%`;
    return hint(h("a", { href: r.href }, h("span", { class: "name" + (r.path ? " path" : "") }, r.path ? h("bdi", {}, r.name) : r.name), h("span", {}, bar), h("span", { class: "num" }, r.value)), r.tip);
  }));
  const top = Math.max(1, ...d.owasp.map((o) => o.count)), topFile = Math.max(1, ...d.files.map((f) => f.count));
  const charts = total ? h("div", { class: "two" },
    h("section", { class: "card stack tight" }, h("h2", {}, "Lỗi theo nhóm ", term("OWASP"), " 2025"), bars(d.owasp.map((o) => ({ name: `${o.code} ${o.name}`, value: o.count, href: list({ owasp: o.code, verdict: "confirmed" }), tip: `${o.code} ${o.name}: ${o.count} lỗi, nặng nhất là ${SEV[o.worst].toLowerCase()}` })), top)),
    h("section", { class: "card stack tight" }, h("h2", {}, "File rủi ro nhất"), bars(d.files.map((f) => ({ name: f.path, path: true, value: f.count, href: list({ q: f.path, verdict: "confirmed" }), tip: `${f.path}: ${f.count} lỗi, nặng nhất là ${SEV[f.worst].toLowerCase()}` })), topFile)))
    : h("div", { class: "card" }, empty(now.review ? "Chưa có lỗi nào được xác minh" : "Không tìm thấy lỗi nào", now.review ? `Còn ${now.review} mục cần bạn xem xét.` : "Phân tích tĩnh không chứng minh được phần mềm hết lỗi, nhưng các loại lỗi ứng dụng biết tìm đều không thấy."));

  root.replaceChildren(h("div", { class: "stack" },
    h("div", { class: "row between" }, h("p", { class: "sub" }, `Quét ${when(scan.created_at)}`), h("div", { class: "row" }, h("a", { class: "btn", href: "#/quet/" + id }, "Nhật ký quét"),
      h("button", { onclick: busy(async () => go("#/quet/" + (await api("POST", "/scans", { project_id: scan.project.id, mode: scan.mode })).id)) }, "Quét lại"),
      d.worst && h("a", { class: "btn primary", href: `#/lo-hong/${id}?f=${d.worst}` }, "Vá lỗi nặng nhất"))),
    scan.status === "partial" && note(`Phần AI chưa trọn vẹn: ${scan.error}`, "", h("div", {}, h("a", { href: "#/quet/" + id }, "Mở tiến trình để chạy tiếp"))),
    scan.degraded.map((x) => note(x + ".")), figures, h("div", { class: "card" }, coverage), charts, d.trend.length > 1 && trend(d.trend, id)));
}

function trend(points, id) {
  const W = 1000, H = 170, L = 34, R = 56, T = 14, B = 26, x = (i) => L + (W - L - R) * i / (points.length - 1), y = (v) => T + (H - T - B) * (1 - v / 100);
  const last = points.at(-1);
  const svg = s("svg", { class: "trend", viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": `Điểm qua ${points.length} lần quét, gần nhất ${last.score} điểm` },
    [0, 50, 100].flatMap((v) => [s("line", { x1: L, x2: W - R, y1: y(v), y2: y(v) }), s("text", { x: L - 8, y: y(v) + 4, "text-anchor": "end" }, String(v))]),
    s("path", { d: "M" + points.map((p, i) => `${x(i)} ${y(p.score)}`).join("L") }),
    points.map((p, i) => s("circle", { class: "dot", cx: x(i), cy: y(p.score), r: 5 })),
    s("text", { class: "last", x: x(points.length - 1) + 12, y: y(last.score) + 4 }, String(last.score)),
    s("text", { x: x(0), y: H - 6 }, when(points[0].created_at).slice(0, 16)), s("text", { x: W - R, y: H - 6, "text-anchor": "end" }, when(last.created_at)));
  points.forEach((p, i) => {
    const hit = s("circle", { class: "hit", cx: x(i), cy: y(p.score), r: 16, tabindex: 0, "aria-label": `${when(p.created_at)}: ${p.score} điểm` });
    svg.append(hint(hit, `${when(p.created_at)}: ${p.score} điểm, hạng ${p.grade}${p.id === id ? " (lần đang xem)" : ""}`));
  });
  return h("section", { class: "card stack tight" }, h("h2", {}, "Điểm lúc quét theo thời gian"), svg, h("p", {}, h("a", { href: "#/lich-su" }, "Xem dạng bảng và so sánh hai lần quét")));
}
