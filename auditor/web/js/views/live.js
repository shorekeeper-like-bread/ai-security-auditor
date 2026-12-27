import { MODE, api, ask, busy, clock, failed, h, icon, note, span, stream } from "../core.js";
import { drawPrivacy, go, loadScan, title } from "../app.js";

const STAGES = { 0: "Lấy mã về", 1: "Lập bản đồ", 2: "Quét nền", 3: "Xác minh", 4: "Tạo bản vá" };
const KEEP = 2000;

/** Hỏi người dùng trước khi mã đi ra khỏi máy. Trả true nếu đồng ý. */
export async function consent(scan, c) {
  const files = Map.groupBy(c.slices, (x) => x.file);
  const rows = [...files].slice(0, 200).map(([f, list]) => h("tr", {}, h("td", { class: "mono" }, f), h("td", { class: "num" }, list.map((x) => x.start === x.end ? x.start : `${x.start}–${x.end}`).join(", "))));
  const v = await ask(`Gửi mã tới ${c.host}?`, [
    h("p", {}, `AI bạn chọn không chạy trên máy này. Để xác minh, ứng dụng cần gửi các đoạn mã dưới đây của dự án ${scan.project.name}. Khóa bí mật đã được che.`),
    c.retention && h("p", {}, `Lưu trữ phía nhà cung cấp: ${c.retention}`),
    h("div", { class: "scroll" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "File"), h("th", {}, "Dòng"))), h("tbody", {}, rows))),
    h("p", { class: "sub" }, "AI có thể xin đọc thêm hàm liên quan trong cùng dự án. Mọi lần gửi đều được ghi lại trong Cài đặt."),
  ], [{ label: "Không gửi", value: "" }, { label: "Đồng ý gửi cho dự án này", value: "ok", class: "primary" }]);
  if (v !== "ok") return false;
  await api("POST", "/consents", { project_id: scan.project.id, host: c.host });
  await loadScan(scan.id);
  drawPrivacy();
  return true;
}

export async function show(root, { id, scan }) {
  title(`Đang kiểm toán ${scan.project.name}`);
  const stages = {}, state = { done: false, asked: null };
  const bar = h("progress", { max: 100, value: 0, "aria-label": "Tiến độ" }), pct = h("b", { class: "num" }, "0%"), eta = h("span", { class: "sub" }), link = h("div");
  const list = h("ol", { class: "stages" }), log = h("div", { class: "log", tabindex: 0, role: "log", "aria-label": "Nhật ký", "aria-live": "off" });
  const follow = h("input", { type: "checkbox", checked: true }), only = h("input", { type: "checkbox", onchange: () => log.classList.toggle("only", only.checked) });
  const actions = h("div", { class: "row" }), end = h("div", { role: "status" });

  function drawStages() {
    list.replaceChildren(...Object.entries(STAGES).filter(([k]) => k !== "0" || stages[0]).map(([k, name]) => {
      const x = stages[k], run = x?.status === "running" && !state.done;
      const mark = !x ? icon("wait") : run ? h("span", { class: "spin" }) : h("span", { class: x.status === "done" ? "ok" : "warn" }, icon(x.status === "done" ? "ok" : "high"));
      return h("li", { class: x ? null : "wait", "aria-current": run && "step" }, mark, h("b", {}, name), h("span", { class: "sum" }, x?.summary || (run ? x.live ?? "" : "")), h("span", { class: "sub num" }, x?.seconds ? `${x.seconds.toLocaleString("vi-VN")} giây` : ""));
    }));
  }
  function line(e) {
    const { level = "info", text, stage } = e.data;
    log.append(h("div", { class: level }, h("time", {}, clock(e.ts)), h("span", {}, text)));
    while (log.childElementCount > KEEP) log.firstChild.remove();
    if (follow.checked) log.scrollTop = log.scrollHeight;
    if (stages[stage]?.status === "running" && level === "info" && stages[stage].live == null) stages[stage].live = "";
  }
  function buttons() {
    const see = h("a", { class: "btn" + (state.done ? " primary" : ""), href: "#/tong-quan/" + id }, "Xem kết quả" + (state.done ? "" : " đã có"));
    const ai = !state.done && scan.mode !== "quick" && stages[3]?.status === "running" && h("button", { onclick: busy(() => api("POST", `/scans/${id}/cancel`, { scope: "ai" })) }, "Dừng AI, giữ kết quả");
    const stop = !state.done && h("button", { class: "danger", onclick: busy(() => api("POST", `/scans/${id}/cancel`, { scope: "all" })) }, "Hủy");
    const show = state.done ? ["done", "partial"].includes(state.status) : state.ready;
    const more = state.done && state.status === "partial" && scan.mode !== "quick" && h("button", { onclick: busy(resume) }, "Chạy tiếp phần AI còn lại");
    const again = state.done && ["failed", "cancelled"].includes(state.status) && h("button", { onclick: busy(async () => go("#/quet/" + (await api("POST", "/scans", { project_id: scan.project.id, mode: scan.mode })).id)) }, "Quét lại");
    actions.replaceChildren(...[show && see, more, again, ai, stop].filter(Boolean));
  }
  async function resume() {
    if (state.asked && !(await consent(scan, state.asked))) return;
    state.asked = null;
    await api("POST", `/scans/${id}/resume`);
    state.done = false; end.replaceChildren(); drawStages(); buttons();
  }
  let fresh = false;      // chỉ tự mở hộp đồng ý với sự kiện vừa tới, không phải khi xem lại lần quét cũ
  function take(e) {
    const d = e.data;
    if (e.type === "stage") { stages[d.stage] = { ...d }; if (d.status === "running") state.done = false; drawStages(); buttons(); }
    else if (e.type === "progress") { bar.value = d.percent; pct.textContent = `${Math.round(d.percent)}%`; eta.textContent = d.eta ? `còn khoảng ${span(d.eta)}` : ""; }
    else if (e.type === "log") { line(e); }
    else if (e.type === "findings.ready") { state.ready = true; buttons(); }
    else if (e.type === "review" && stages[3]) { stages[3].live = `AI đã xem ${d.done}/${d.total}`; drawStages(); drawPrivacy(true); }
    else if (e.type === "consent") { state.asked = d; }
    else if (e.type === "done") {
      state.done = true; state.status = d.status; eta.textContent = "";
      title({ done: "Đã kiểm toán xong ", partial: "Xong một phần: ", cancelled: "Đã hủy quét ", failed: "Quét hỏng: " }[d.status] + scan.project.name);
      end.replaceChildren(d.status === "done" ? note(d.grade ? `Hạng ${d.grade}, ${d.score}/100 điểm.` : "Đã quét xong. Chưa chấm điểm vì phân tích được dưới 80% số file.", "ok")
        : d.status === "partial" ? note(`Phân tích tĩnh đã xong và dùng được. Phần AI chưa trọn vẹn: ${d.error}`)
          : d.status === "failed" ? note(d.error || "Lần quét bị hỏng.", "bad") : note("Bạn đã hủy lần quét này."));
      drawStages(); buttons();
      loadScan(id).then((x) => { scan = x; }).catch(() => {});
      if (state.asked && fresh) resume().catch(failed);
    }
  }
  root.replaceChildren(h("div", { class: "stack narrow" }, link,
    h("div", { class: "card stack tight" }, h("div", { class: "row between" }, h("span", {}, MODE[scan.mode]), h("span", { class: "row" }, eta, pct)), bar, list), end, actions,
    h("div", { class: "row between" }, h("h2", {}, "Nhật ký"), h("div", { class: "row sub" }, h("label", { class: "check" }, only, "Chỉ cảnh báo"), h("label", { class: "check" }, follow, "Tự cuộn"))), log));
  drawStages(); buttons();
  const live = ["queued", "running"].includes(scan.status);
  setTimeout(() => { fresh = true; }, live ? 0 : 3000);
  return stream(id, 0, take, (on) => link.replaceChildren(on ? "" : note("Mất kết nối với ứng dụng, đang nối lại.")));
}
