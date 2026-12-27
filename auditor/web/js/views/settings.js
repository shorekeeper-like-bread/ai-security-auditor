import { PLACE, api, ask, busy, call, copy, failed, get, h, icon, note, num, size, toast, when } from "../core.js";
import { drawPrivacy, loadScan, title } from "../app.js";

export async function show(root, { alive }) {
  title("Cài đặt");
  let ai = await get("/settings/ai");
  const [sent, disk, allowed, projects] = await Promise.all([get("/settings/sent"), get("/settings/storage"), get("/consents"), get("/projects")]);

  // ---- AI ----
  const provider = h("select", { id: "f-provider" }, ai.providers.map((p) => h("option", { value: p.id }, p.label)));
  const url = h("input", { id: "f-url", type: "url", spellcheck: "false" }), key = h("input", { id: "f-key", type: "password", autocomplete: "off" });
  const model = h("input", { id: "f-model", list: "models", spellcheck: "false" }), models = h("datalist", { id: "models" });
  const ctx = h("input", { id: "f-ctx", type: "number", min: 4096, max: 262144, step: 1024 }), steps = h("input", { id: "f-steps", type: "number", min: 1, max: 12 });
  const rowUrl = field("Địa chỉ máy chủ", url), keyNote = h("span", { class: "sub" }), rowKey = field("Khóa API", key, keyNote), warn = h("div"), result = h("ul", { class: "steps", role: "status" });
  const drop = h("button", { onclick: busy(async () => { ai = await api("DELETE", `/settings/ai/key?provider=${provider.value}`); fill(false); }) }, "Xóa khóa đã lưu");

  function field(name, input, ...more) { return h("div", { class: "field" }, h("label", { for: input.id }, name), input, more); }
  const info = () => ai.providers.find((p) => p.id === provider.value);
  function fill(all = true) {
    if (all) { provider.value = ai.provider; url.value = ai.base_url; model.value = ai.model; ctx.value = ai.num_ctx; steps.value = ai.max_steps; }
    const p = info();
    rowUrl.hidden = p.fixed; rowKey.hidden = !p.key;
    keyNote.textContent = ai.keys[p.id] ? `Đã lưu khóa ${ai.keys[p.id]}. Nhập khóa mới để thay.` : p.id === "compat" ? "Bỏ trống nếu máy chủ không cần khóa." : "Khóa được Windows mã hóa theo tài khoản của bạn và không hiện lại.";
    drop.hidden = !ai.keys[p.id];
    const out = p.fixed || (ai.provider === p.id && ai.place === "external");
    warn.replaceChildren(out ? note(`Khi dùng ${p.fixed ? p.label : "model này"}, các đoạn mã liên quan sẽ rời khỏi máy này.`, "", h("p", {}, `Ứng dụng hỏi bạn theo từng dự án trước lần gửi đầu tiên. ${p.retention}`)) : "");
  }
  provider.addEventListener("change", () => { const p = info(); url.value = p.base_url; model.value = p.id === "ollama" ? "qwen3.5:9b" : p.id === "claude" ? "claude-opus-5-6" : ""; key.value = ""; fill(false); result.replaceChildren(); });

  async function save() {
    ai = await api("PUT", "/settings/ai", { provider: provider.value, base_url: url.value, model: model.value, num_ctx: Number(ctx.value), max_steps: Number(steps.value) });
    if (key.value) {
      ai = await api("PUT", "/settings/ai/key", { provider: provider.value, key: key.value });
      key.value = "";
      if (!ai.saved) toast("Windows không mã hóa được khóa, nên khóa chỉ được giữ tới khi tắt ứng dụng.");
    }
    fill(); drawPrivacy();
    get("/settings/ai/models").then((r) => models.replaceChildren(...r.models.map((m) => h("option", { value: m })))).catch(() => {});
  }
  async function test() {
    await save();
    const rows = new Map();
    result.replaceChildren();
    const r = await call("POST", "/settings/ai/test");
    const reader = r.body.pipeThrough(new TextDecoderStream()).getReader();
    let rest = "";
    for (;;) {
      const { value, done } = await reader.read();
      if (done || !alive()) break;
      const parts = (rest + value).split("\n");
      rest = parts.pop();
      for (const x of parts.map((t) => JSON.parse(t))) {
        if (x.done) { result.append(h("li", {}, h("span", { class: x.level === "ok" ? "ok" : x.level === "warn" ? "warn" : "bad" }, icon(x.level === "ok" ? "ok" : x.level === "warn" ? "high" : "bad")), h("b", {}, { ok: "Dùng được đầy đủ", warn: "Dùng được nhưng giảm", bad: "Chưa dùng được" }[x.level]), h("span"))); continue; }
        const li = h("li", {}, x.level === "running" ? h("span", { class: "spin" }) : h("span", { class: x.level }, icon(x.level === "ok" ? "ok" : x.level === "warn" ? "high" : "bad")), h("span", {}, x.step),
          h("span", {}, x.detail, x.fix && h("span", {}, h("br"), "Mở cửa sổ lệnh rồi gõ: ", h("span", { class: "cmd" }, h("code", {}, x.fix), h("button", { class: "plain", onclick: () => copy(x.fix), "aria-label": "Sao chép lệnh" }, icon("copy"))))));
        rows.has(x.step) ? rows.get(x.step).replaceWith(li) : result.append(li);
        rows.set(x.step, li);
      }
    }
    ai = await get("/settings/ai");
  }
  const aiCard = h("section", { class: "card stack" }, h("h2", {}, "AI"), h("p", { class: "sub" }, "AI không bắt buộc. Quét nhanh, bản vá theo khuôn và hoàn tác đều chạy không cần AI."),
    field("Nhà cung cấp", provider), rowUrl, rowKey, field("Model", model, models), warn,
    h("details", {}, h("summary", {}, "Tùy chọn thêm"), h("div", { class: "stack tight" }, field("Độ dài ngữ cảnh", ctx, h("span", { class: "sub" }, "Số token model đọc được mỗi lần. Card 8 GB nên để 8192.")), field("Số bước tối đa", steps, h("span", { class: "sub" }, "Số lần AI được hỏi hoặc đọc thêm mã cho mỗi phát hiện.")))),
    h("div", { class: "row" }, h("button", { class: "primary", onclick: busy(test) }, "Kiểm tra kết nối"), h("button", { onclick: busy(async () => { await save(); toast("Đã lưu."); }) }, "Lưu"), drop), result);

  // ---- giao diện ----
  const meta = document.querySelector('meta[name="color-scheme"]');
  const theme = h("select", { id: "f-theme", onchange: () => {
    theme.value ? localStorage.setItem("color-scheme", theme.value) : localStorage.removeItem("color-scheme");
    meta.content = theme.value || "light dark";
  } }, h("option", { value: "" }, "Theo Windows"), h("option", { value: "light" }, "Sáng"), h("option", { value: "dark" }, "Tối"));
  theme.value = localStorage.getItem("color-scheme") ?? "";

  // ---- dữ liệu ----
  const total = Object.values(disk.bytes).reduce((a, b) => a + b, 0);
  const table = (heads, rows) => h("div", { class: "scroll" }, h("table", {}, h("thead", {}, h("tr", {}, heads.map((x) => h("th", {}, x)))), h("tbody", {}, rows)));
  async function removeProject(p) {
    const v = await ask(`Xóa dữ liệu của ${p.name}?`, h("p", {}, p.is_workspace ? "Xóa mọi lần quét, bản sao lưu và bản mã mà ứng dụng đã chép về. Không khôi phục được." : "Xóa mọi lần quét và bản sao lưu dùng để hoàn tác. Không khôi phục được. Thư mục mã nguồn của bạn không bị đụng tới."), [{ label: "Giữ lại", value: "" }, { label: "Xóa", value: "ok", class: "danger" }]);
    if (v === "ok") { await api("DELETE", "/projects/" + p.id); location.reload(); }
  }
  const dataCard = h("section", { class: "card stack" }, h("div", { class: "row between" }, h("h2", {}, "Dữ liệu trên máy"), h("button", { onclick: busy(() => api("POST", "/settings/open-home")) }, icon("folder"), "Mở thư mục dữ liệu")),
    h("p", {}, `${size(total)} tại `, h("code", {}, disk.home), `. Bản chép từ ZIP, Git, mẫu ${size(disk.bytes.ws)}, bản sao lưu ${size(disk.bytes.backups)}, bộ nhớ tạm ${size(disk.bytes.cache)}, cơ sở dữ liệu ${size(disk.bytes.db)}.`),
    projects.length > 0 && table(["Dự án", "Nguồn", ""], projects.map((p) => h("tr", {}, h("td", {}, p.name), h("td", { class: "mono" }, p.source_type === "folder" ? p.root_path : p.source_ref), h("td", {}, h("button", { class: "link", onclick: busy(() => removeProject(p)) }, "Xóa dữ liệu"))))));
  const consentCard = allowed.length > 0 && h("section", { class: "card stack" }, h("h2", {}, "Dự án được phép gửi mã ra ngoài"), table(["Dự án", "Máy chủ", "Từ ngày", ""], allowed.map((c) => {
    const tr = h("tr", {}, h("td", {}, c.name), h("td", { class: "mono" }, c.host), h("td", {}, when(c.created_at)), h("td", {}, h("button", { class: "link", onclick: busy(async () => { await api("DELETE", `/consents?${new URLSearchParams({ project_id: c.project_id, host: c.host })}`); tr.remove(); const open = sessionStorage.getItem("scan"); if (open) await loadScan(open); drawPrivacy(); }) }, "Thu hồi")));
    return tr;
  })));
  const slices = (list) => list.map((x) => `${x.file}:${x.start}–${x.end}`).join(", ");
  const sentCard = h("section", { class: "card stack" }, h("h2", {}, "Nhật ký mã đã đưa cho AI"), sent.length ? h("details", {}, h("summary", {}, `${num(sent.length)} lượt gần nhất, ${num(sent.filter((x) => x.place !== "local").length)} lượt ra khỏi máy`),
    table(["Lúc", "Dự án", "Nơi nhận", "File và dòng"], sent.map((x) => h("tr", {}, h("td", { class: "num" }, when(x.created_at)), h("td", {}, x.project), h("td", {}, `${x.model}, ${PLACE[x.place]}`), h("td", { class: "mono" }, slices(x.sent_slices)))))) : h("p", { class: "sub" }, "Chưa đưa đoạn mã nào cho AI."));

  root.replaceChildren(h("div", { class: "stack narrow" }, aiCard, h("section", { class: "card stack" }, h("h2", {}, "Giao diện"), field("Màu nền", theme)), dataCard, consentCard, sentCard));
  fill();
  get("/settings/ai/models").then((r) => models.replaceChildren(...r.models.map((m) => h("option", { value: m })))).catch(() => {});
}
