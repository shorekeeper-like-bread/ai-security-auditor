import { MODE, SEV, STATUS, api, ask, busy, download, empty, get, h, icon, num, openReport, problem, toast, when } from "../core.js";
import { title } from "../app.js";

export async function show(root) {
  title("Lịch sử và báo cáo");
  const picked = new Set(), out = h("div");
  const compare = h("button", { disabled: true, onclick: busy(diff) }, "So sánh hai lần đã chọn");

  async function load() {
    const rows = await get("/scans");
    if (!rows.length) return root.replaceChildren(empty("Chưa có lần quét nào", "Quét một dự án, kết quả sẽ được giữ lại ở đây.", h("a", { class: "btn primary", href: "#/moi" }, "Kiểm toán mới")));
    picked.clear(); compare.disabled = true;
    const line = (r) => {
      const usable = ["done", "partial"].includes(r.status);
      const box = h("input", { type: "checkbox", disabled: !usable, "aria-label": `Chọn lần quét ${r.project} ${when(r.created_at)}`, "data-project": r.project_id, onchange: () => {
        box.checked ? picked.add(r.id) : picked.delete(r.id);
        if (picked.size > 2) { const first = [...picked][0]; picked.delete(first); root.querySelector(`[data-id="${first}"] input`).checked = false; }
        compare.disabled = picked.size !== 2;
      } });
      const kind = h("select", { "aria-label": "Xuất báo cáo", disabled: !usable, onchange: async () => { const f = kind.value; kind.value = ""; try { await openReport(r.id, r.project, f); } catch (e) { toast(e.message); } } },
        h("option", { value: "" }, "Báo cáo"), h("option", { value: "print" }, "Mở để in hoặc lưu PDF"), h("option", { value: "html" }, "Tải HTML"), h("option", { value: "md" }, "Tải Markdown"), h("option", { value: "json" }, "Tải JSON"));
      return h("tr", { "data-id": r.id }, h("td", {}, box), h("td", {}, h("a", { href: `#/${usable ? "tong-quan" : "quet"}/${r.id}` }, r.project)), h("td", { class: "num" }, when(r.created_at)), h("td", {}, MODE[r.mode]),
        h("td", { title: r.error ?? null }, STATUS[r.status]), h("td", { class: "num" }, r.grade ? `${r.grade}, ${r.score}` : ""), h("td", {}, kind),
        h("td", {}, h("button", { class: "plain", "aria-label": `Xóa lần quét ${r.project} ${when(r.created_at)}`, onclick: busy(() => remove(r)) }, icon("close"))));
    };
    const copies = [...new Map(rows.filter((r) => r.source_type !== "folder").map((r) => [r.project_id, r])).values()];
    root.replaceChildren(h("div", { class: "stack" }, h("div", { class: "row between" }, h("p", { class: "sub" }, "Chọn hai lần quét của cùng một dự án để xem lỗi nào đã hết, lỗi nào mới."), compare), out,
      h("div", { class: "scroll" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, h("span", { hidden: true }, "Chọn")), ["Dự án", "Thời gian", "Chế độ", "Trạng thái", "Điểm lúc quét", "Báo cáo"].map((x) => h("th", {}, x)), h("th"))), h("tbody", {}, rows.map(line)))),
      copies.length > 0 && h("details", {}, h("summary", {}, "Tải mã đã vá của dự án từ ZIP, Git, mẫu"), h("ul", {}, copies.map((r) => h("li", {}, `${r.project}, ${when(r.created_at)}: `, h("button", { class: "link", onclick: busy(() => download(`/projects/${r.project_id}/export.zip`, r.project + ".zip")) }, "Tải ZIP")))))));
  }
  async function remove(r) {
    const v = await ask("Xóa lần quét này?", h("p", {}, `Kết quả quét ${r.project} ngày ${when(r.created_at)} sẽ mất, kể cả thông tin để hoàn tác các bản vá đã áp dụng từ lần quét đó. Mã nguồn không bị đụng tới.`), [{ label: "Giữ lại", value: "" }, { label: "Xóa", value: "ok", class: "danger" }]);
    if (v === "ok") { await api("DELETE", "/scans/" + r.id); await load(); }
  }
  async function diff() {
    const ids = [...root.querySelectorAll("tr[data-id]")].filter((x) => picked.has(x.dataset.id));
    if (new Set(ids.map((x) => x.querySelector("input").dataset.project)).size > 1) return toast("Hai lần quét phải thuộc cùng một dự án.");
    const [b, a] = ids.map((x) => x.dataset.id);        // bảng xếp mới trước, nên dòng dưới là lần cũ
    const d = await get(`/compare?a=${a}&b=${b}`);
    const part = (name, list, scan) => h("section", { class: "stack tight" }, h("h3", {}, `${name} (${num(list.length)})`), list.length ? h("ul", {}, list.map((f) => h("li", {}, h("a", { href: `#/lo-hong/${scan}?f=${f.id}` }, f.title_vi), ` ${f.path}:${f.start_line}, ${SEV[f.severity].toLowerCase()}`))) : h("p", { class: "sub" }, "Không có."));
    out.replaceChildren(h("div", { class: "card stack" }, h("h2", {}, `Từ ${when(d.a.created_at)} tới ${when(d.b.created_at)}: điểm ${d.a.score ?? "chưa chấm"} thành ${d.b.score ?? "chưa chấm"}`), part("Đã hết", d.fixed, a), part("Mới xuất hiện", d.new, b), part("Còn lại", d.same, b)));
  }
  try { await load(); } catch (e) { root.replaceChildren(problem(e, load)); }
}
