import { ApiError, PLACE, api, ask, busy, call, empty, failed, get, h, icon, loading, note, num, problem, span } from "../core.js";
import { go, title } from "../app.js";

const MODES = [["quick", "Quét nhanh", "Phân tích tĩnh và khuôn vá có sẵn. Không cần AI."], ["standard", "Kiểm toán chuẩn", "Thêm AI đọc lại từng phát hiện và giải thích."],
  ["deep", "Kiểm toán sâu", "Thêm AI viết bản vá cho lỗi không có khuôn sẵn."]];
const TABS = [["folder", "Thư mục trên máy"], ["zip", "File ZIP"], ["git", "Link Git"]];

export async function show(root, { alive }) {
  title("Kiểm toán mới");
  const [ai, projects] = await Promise.all([get("/settings/ai"), get("/projects")]);
  let tab = "folder", mode = "quick", picked = null, ready = null;

  const pane = h("div", { role: "tabpanel", id: "pane", "aria-labelledby": "tab-folder" });
  const info = h("div", { class: "stack tight", role: "status" });
  const tabs = h("div", { class: "tabs", role: "tablist" }, TABS.map(([k, label]) => h("button", { role: "tab", id: "tab-" + k, "aria-controls": "pane", onclick: () => choose(k), onkeydown: move }, label)));
  const start = h("button", { class: "primary", disabled: true, onclick: busy(() => run(picked)) }, "Bắt đầu kiểm toán");
  const aiLine = h("p", { class: "sub" }, "Đang kiểm tra AI");
  const modes = h("fieldset", { class: "modes" }, h("legend", { hidden: true }, "Chế độ"), MODES.map(([k, name, text]) => h("label", { class: "mode" },
    h("input", { type: "radio", name: "mode", value: k, checked: k === "quick", disabled: k !== "quick", onchange: () => { mode = k; } }),
    h("b", {}, name), h("span", { class: "sub" }, text), h("span", { class: "time num", "data-mode": k }))));

  function move(e) {
    const step = { ArrowRight: 1, ArrowLeft: -1 }[e.key];
    if (!step) return;
    const i = (TABS.findIndex(([k]) => k === tab) + step + TABS.length) % TABS.length;
    choose(TABS[i][0]);
    tabs.children[i].focus();
  }
  function choose(k) {
    tab = k; picked = null; info.replaceChildren(); start.disabled = true;
    [...tabs.children].forEach((b, i) => { const on = TABS[i][0] === k; b.setAttribute("aria-selected", on); b.tabIndex = on ? 0 : -1; });
    pane.setAttribute("aria-labelledby", "tab-" + k);
    pane.replaceChildren(PANES[k]());
    times();
  }
  function ok(p, text, extra) {       // p: dữ liệu để tạo dự án, hoặc dự án đã có
    picked = p; start.disabled = false;
    info.replaceChildren(h("p", {}, text), extra ? h("p", { class: "sub" }, extra) : "");
  }
  const langs = (o) => Object.entries(o).map(([k, n]) => `${num(n)} file ${k}`).join(", ");

  async function inspect(path) {
    picked = null; start.disabled = true;
    info.replaceChildren(h("div", { class: "row" }, h("span", { class: "spin" }), "Đang xem thư mục"));
    try {
      const r = await get("/fs/inspect?path=" + encodeURIComponent(path));
      if (!alive()) return;
      if (!r.files) return info.replaceChildren(note("Thư mục này không có file mã nguồn nào mà ứng dụng đọc được.", "", h("p", { class: "sub" }, "Hỗ trợ Python, JavaScript, TypeScript, Java, PHP, C#.")));
      const skip = Object.entries(r.skipped).map(([k, n]) => `${num(n)} file trong ${k}`).join(", ");
      ok({ source: "folder", path: r.path }, langs(r.files_by_lang) + (r.truncated ? " (thư mục lớn, mới đếm một phần)" : ""), skip && `Bỏ qua ${skip}.`);
      times(r.est_seconds);
    } catch (e) { info.replaceChildren(problem(e)); }
  }
  function times(sec) {
    const per = ai.probe ? ai.probe.seconds / ai.probe.total : 0;
    for (const t of modes.querySelectorAll("[data-mode]")) {
      const base = sec ? `khoảng ${span(sec)}` : "";
      t.textContent = t.dataset.mode === "quick" ? base : ready && per ? [base, `thêm khoảng ${span(per)} mỗi phát hiện`].filter(Boolean).join(", ") : base;
    }
  }

  const PANES = {
    folder() {
      const input = h("input", { type: "text", placeholder: "Ví dụ D:\\du-an\\shop-api", "aria-label": "Đường dẫn thư mục", spellcheck: "false", onkeydown: (e) => { if (e.key === "Enter") inspect(input.value); },
        onchange: () => input.value.trim() && inspect(input.value) });
      const set = (p) => { if (p) { input.value = p; inspect(p); } };
      const pick = async () => {
        try { set((await api("POST", "/fs/pick")).path); } catch (e) { if (e.code !== "NO_DIALOG") throw e; set(await browse()); }
      };
      const old = projects.filter((p) => p.source_type === "folder").slice(0, 5);
      return h("div", { class: "stack tight" }, h("div", { class: "row" }, h("div", { class: "grow" }, input), h("button", { onclick: busy(pick) }, icon("folder"), "Chọn thư mục"),
        h("button", { class: "plain", onclick: busy(async () => set(await browse())) }, "Duyệt tại đây")),
        old.length > 0 && h("p", { class: "sub" }, "Gần đây: ", old.map((p, i) => [i ? ", " : "", h("button", { class: "link", onclick: () => set(p.root_path) }, p.name)])));
    },
    zip() {
      const file = h("input", { type: "file", accept: ".zip", hidden: true, onchange: () => file.files[0] && send(file.files[0]) });
      const box = h("div", { class: "drop" }, h("p", {}, "Kéo file .zip vào đây, hoặc"), h("button", { onclick: () => file.click() }, "Chọn file ZIP"), h("p", { class: "sub" }, "Tối đa 300 MB. Bản vá được ghi vào bản giải nén, tải về ở màn hình Lịch sử."), file);
      return box;
    },
    git() {
      const input = h("input", { type: "url", placeholder: "https://github.com/ten/du-an", "aria-label": "Link Git", spellcheck: "false", oninput: () => {
        const good = /^https:\/\/[^\s/@]+\/\S+/.test(input.value.trim());
        good ? ok({ source: "git", url: input.value.trim() }, "Mã sẽ được tải về bằng Git khi bắt đầu.", "Chỉ kho công khai. Kho riêng thì clone về máy rồi chọn thư mục.") : (start.disabled = true, info.replaceChildren());
      } });
      return input;
    },
  };

  async function send(file) {
    if (!/\.zip$/i.test(file.name)) return info.replaceChildren(note("Chỉ nhận file .zip.", "", h("p", { class: "sub" }, "Nếu mã nằm trong thư mục, hãy dùng nút Chọn thư mục để vá được ngay tại chỗ.")));
    info.replaceChildren(h("div", { class: "row" }, h("span", { class: "spin" }), `Đang đọc ${file.name}`));
    const form = new FormData();
    form.append("file", file);
    try {
      const p = await (await call("POST", "/projects/upload", form)).json();
      if (alive()) ok(p, `${file.name}: ${langs(p.files_by_lang) || "không thấy file mã nguồn được hỗ trợ"}`);
    } catch (e) { info.replaceChildren(problem(e)); }
  }
  const drag = (e) => {
    if (!e.dataTransfer?.types.includes("Files")) return;
    e.preventDefault();
    root.querySelector(".drop")?.classList.toggle("over", e.type === "dragover");
    if (e.type !== "drop") return;
    const item = e.dataTransfer.items[0], entry = item?.webkitGetAsEntry?.();
    if (tab !== "zip") choose("zip");
    if (entry?.isDirectory) return info.replaceChildren(note("Trình duyệt không cho biết thư mục này nằm ở đâu.", "", h("p", { class: "sub" }, "Dùng nút Chọn thư mục ở thẻ Thư mục trên máy để quét và vá tại chỗ.")));
    if (e.dataTransfer.files[0]) send(e.dataTransfer.files[0]);
  };
  for (const t of ["dragover", "dragleave", "drop"]) addEventListener(t, drag);

  async function run(p) {
    const project = p.id ? p : await api("POST", "/projects", p);
    const scan = await api("POST", "/scans", { project_id: project.id, mode });
    go("#/quet/" + scan.id);
  }
  const sample = h("button", { onclick: busy(() => run({ source: "sample" })) }, "Thử với dự án mẫu");

  root.replaceChildren(h("div", { class: "stack narrow" }, h("div", { class: "row between" }, tabs, sample), pane, info, modes, aiLine, h("div", {}, start)));
  choose("folder");

  // chỉ mở hai chế độ có AI khi máy chủ AI trả lời và có model
  try {
    const { models } = await get("/settings/ai/models");
    ready = models.includes(ai.model) || models.includes(ai.model + ":latest");
    if (!alive()) return;
    if (!ready) throw new ApiError({ message: `Máy chủ AI chưa có model ${ai.model}.` });
    modes.querySelectorAll("input").forEach((i) => { i.disabled = false; });
    const weak = ai.probe && !ai.probe.trusted;
    aiLine.replaceChildren(`AI: ${ai.model} ${PLACE[ai.place]}. `, ai.place === "local" ? "Mã nguồn không rời khỏi máy." : `Ứng dụng sẽ hỏi trước khi gửi mã tới ${ai.host}.`,
      weak ? ` Model này đạt ${ai.probe.score}/${ai.probe.total} ca mẫu nên chỉ viết giải thích, không đổi kết luận.` : "");
    times();
  } catch (e) {
    if (alive()) aiLine.replaceChildren(e.message + " Quét nhanh vẫn dùng được đầy đủ. ", h("a", { href: "#/cai-dat" }, "Bật AI trên máy"));
  }
  return () => { for (const t of ["dragover", "dragleave", "drop"]) removeEventListener(t, drag); };
}

/** Duyệt thư mục ngay trong ứng dụng, dùng khi không mở được hộp thoại Windows. */
function browse() {
  let now = "";
  const where = h("p", { class: "mono" }), list = h("div", { class: "browse" });
  async function open(path) {
    list.replaceChildren(loading());
    try {
      const r = await get("/fs/list?path=" + encodeURIComponent(path));
      now = r.path;
      where.textContent = now || "Các ổ đĩa";
      list.replaceChildren(...(r.parent != null ? [h("button", { type: "button", onclick: () => open(r.parent) }, icon("back"), "Lên một cấp")] : [h("button", { type: "button", onclick: () => open(r.home) }, icon("folder"), "Thư mục cá nhân")]),
        ...r.dirs.map((d) => h("button", { type: "button", onclick: () => open(d.path) }, icon("folder"), d.name)), ...(r.dirs.length ? [] : [empty("Không có thư mục con")]));
    } catch (e) { failed(e); if (path) open(""); }
  }
  open("");
  return ask("Chọn thư mục mã nguồn", [where, list], [{ label: "Dùng thư mục này", value: "ok", class: "primary" }, { label: "Đóng", value: "" }]).then((v) => v === "ok" ? now : "");
}
