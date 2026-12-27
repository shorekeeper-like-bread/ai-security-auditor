import { SEV, codeLines, empty, get, h, icon, loading, num, problem, sev } from "../core.js";
import { setQuery, title } from "../app.js";

const library = () => window.cytoscape ? Promise.resolve() : new Promise((ok, no) => {
  const el = h("script", { src: "/static/vendor/cytoscape.min.js" });
  el.onload = ok; el.onerror = () => no(new Error("Không nạp được thư viện vẽ bản đồ."));
  document.head.append(el);
});
const label = (n) => n.kind === "module" ? n.file.split("/").at(-1) : n.label.includes("@") ? `${n.file.split("/").at(-1)}:${n.line}` : n.kind === "function" || n.kind === "method" ? n.label + "()" : n.label;

export async function show(root, { id, scan, query, alive }) {
  title(`Bản đồ mã nguồn của ${scan.project.name}`);
  await library();
  if (!alive()) return;
  let level = query.get("level") === "function" ? "function" : "file", focus = query.get("q") ?? "", cy = null, data = null;
  const draw = h("div", { class: "draw", role: "img", "aria-label": "Đồ thị các file và lời gọi giữa chúng. Danh sách tương đương nằm trong ngăn bên phải." });
  const drawer = h("aside", { class: "drawer", hidden: true, "aria-label": "Chi tiết" });
  const seg = h("div", { class: "seg", role: "group", "aria-label": "Mức chi tiết" }, [["file", "Theo file"], ["function", "Theo hàm"]].map(([k, t]) => h("button", { "data-k": k, onclick: () => { level = k; load(); } }, t)));
  const search = h("input", { type: "search", placeholder: "Tìm file hoặc hàm", "aria-label": "Tìm file hoặc hàm", list: "names", value: focus });
  const names = h("datalist", { id: "names" });
  const legend = h("div", { class: "legend" });
  const zoom = (k) => cy?.zoom({ level: cy.zoom() * k, renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 } });
  const box = h("div", { class: "map" }, h("div", { class: "canvas" }, h("div", { class: "tools" }, seg, h("form", { onsubmit: (e) => { e.preventDefault(); focus = search.value.trim(); load(); } }, search, names),
    h("div", { class: "seg" }, h("button", { onclick: () => zoom(1.300), "aria-label": "Phóng to" }, "+"), h("button", { onclick: () => zoom(1 / 1.300), "aria-label": "Thu nhỏ" }, "−"), h("button", { onclick: () => cy?.fit(undefined, 60) }, "Vừa khung")),
    h("button", { onclick: () => listAll() }, "Danh sách")), draw, legend), drawer);
  root.replaceChildren(box);

  const css = (v) => { const p = h("i", {}); p.style.color = `var(--${v})`; document.body.append(p); const c = getComputedStyle(p).color; p.remove(); return toRgb(c); };
  // light-dark() trả về dạng màu mà Cytoscape không đọc được, nên đổi qua canvas
  function toRgb(c) { const x = document.createElement("canvas").getContext("2d", { willReadFrequently: true }); x.fillStyle = c; x.fillRect(0, 0, 1, 1); const [r, g, b] = x.getImageData(0, 0, 1, 1).data; return `rgb(${r},${g},${b})`; }

  async function load() {
    seg.querySelectorAll("button").forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.k === level)));
    setQuery({ level: level === "function" && "function", q: focus });
    draw.replaceChildren(loading("Đang vẽ bản đồ")); close();
    try { data = await get(`/scans/${id}/graph?${new URLSearchParams({ level, focus })}`); } catch (e) { return draw.replaceChildren(problem(e, load)); }
    if (!alive()) return;
    names.replaceChildren(...data.nodes.slice(0, 200).map((n) => h("option", { value: n.kind === "file" ? n.file : n.label })));
    draw.replaceChildren();
    const c = Object.fromEntries(["text", "sub", "card", "edge", "accent", "critical", "high", "medium", "low", "bg"].map((k) => [k, css(k)]));
    legend.replaceChildren(h("span", {}, data.shown < data.total ? `Hiện ${num(data.shown)}/${num(data.total)} ${data.level === "function" ? "hàm" : data.level === "folder" ? "mục, gộp theo thư mục" : "file"}, quanh ${focus ? "chỗ tìm" : "lỗi đã xác minh"}` : `${num(data.total)} ${data.level === "function" ? "hàm" : "file"}`),
      ...[["hot", "đường đi của lỗi", (e) => e.hot], ["", "lời gọi", (e) => !e.hot && e.sure], ["maybe", "lời gọi chưa chắc chắn", (e) => !e.sure]].filter(([, , has]) => data.edges.some(has)).map(([k, t]) => h("span", { class: "key" }, h("i", { class: k }), t)));
    if (!data.nodes.length) return draw.replaceChildren(empty("Không tìm thấy", focus ? `Không có file hoặc hàm nào tên ${focus}.` : "Dự án chưa có gì để vẽ.", focus && h("button", { onclick: () => { focus = search.value = ""; load(); } }, "Xem lại toàn bản đồ")));
    cy = window.cytoscape({
      container: draw, minZoom: 0.15, maxZoom: 3,
      elements: [...data.nodes.map((n) => ({ data: { id: n.id, label: label(n) + (n.findings.length ? `  ${n.findings.length} lỗi` : ""), worst: n.worst ?? "none", hot: n.hot ? 1 : 0 } })),
        ...data.edges.map((e, i) => ({ data: { id: "e" + i, source: e.source, target: e.target, hot: e.hot ? 1 : 0, sure: e.sure ? 1 : 0 } }))],
      style: [
        { selector: "node", style: { label: "data(label)", "font-family": "Segoe UI, sans-serif", "font-size": 13, color: c.text, "text-valign": "center", "background-color": c.card, "border-color": c.edge, "border-width": 1, shape: "round-rectangle",
          width: (n) => n.data("label").length * 7.300 + 24, height: 32 } },
        ...Object.keys(SEV).map((k) => ({ selector: `node[worst="${k}"]`, style: { "border-color": c[k], "border-width": 2.500 } })),
        { selector: "edge", style: { width: 1.300, "line-color": c.edge, "target-arrow-color": c.edge, "target-arrow-shape": "triangle", "arrow-scale": 0.900, "curve-style": "bezier", opacity: 0.800 } },
        { selector: "edge[sure=0]", style: { "line-style": "dashed" } },
        { selector: "edge[hot=1]", style: { width: 3, "line-color": c.critical, "target-arrow-color": c.critical, opacity: 1 } },
        { selector: "node:selected", style: { "border-color": c.accent, "border-width": 3 } },
      ],
      layout: { name: "breadthfirst", directed: true, animate: false, avoidOverlap: true },
    });
    wrap(cy);
    if (cy.zoom() > 1.200) { cy.zoom(1.200); cy.center(); }
    cy.on("tap", "node", (e) => pick(e.target.id()));
    cy.on("tap", (e) => { if (e.target === cy) close(); });
    const exact = focus && data.nodes.find((n) => n.file === focus || n.label === focus);
    if (exact) pick(exact.id);
  }
  // breadthfirst chỉ cho biết tầng: tự xếp từng tầng để ô không đè nhau, tầng quá rộng thì xuống dòng
  function wrap(g) {
    const layers = Map.groupBy(g.nodes().toArray(), (n) => Math.round(n.position("y")));
    const wide = (row) => row.reduce((w, n) => w + n.width() + 28, 0);
    const max = Math.max(760, Math.sqrt(wide(g.nodes().toArray()) * 70 * g.width() / g.height()));
    let y = 0;
    for (const [, layer] of [...layers].sort((a, b) => a[0] - b[0])) {
      const rows = [[]];
      for (const n of layer.sort((a, b) => a.position("x") - b.position("x"))) {
        if (rows.at(-1).length && wide([...rows.at(-1), n]) > max) rows.push([]);
        rows.at(-1).push(n);
      }
      for (const row of rows) {
        let x = -wide(row) / 2;
        for (const n of row) { n.position({ x: x + n.width() / 2, y }); x += n.width() + 28; }
        y += 58;
      }
      y += 50;
    }
    g.fit(undefined, 60);
  }
  // ngăn bên phải mở hay đóng thì giữ nguyên điểm giữa của bản đồ
  const refit = () => requestAnimationFrame(() => { if (!cy) return; const w = cy.width(); cy.resize(); cy.panBy({ x: (cy.width() - w) / 2, y: 0 }); });
  function openDrawer(...kids) { drawer.hidden = false; box.classList.add("open"); drawer.replaceChildren(h("div", { class: "stack" }, ...kids)); refit(); }
  function close() { drawer.hidden = true; box.classList.remove("open"); refit(); }
  const head = (text) => h("div", { class: "row between" }, h("h2", { class: "grow" }, text), h("button", { class: "plain", onclick: () => { cy?.elements().unselect(); close(); }, "aria-label": "Đóng" }, icon("close")));
  const jump = (n) => h("li", {}, h("button", { class: "link", onclick: () => pick(n.id) }, label(n)));

  async function pick(nid) {
    const n = data.nodes.find((x) => x.id === nid), by = (i) => data.nodes.find((x) => x.id === i);
    cy.elements().unselect(); cy.$id(nid).select();
    const callers = data.edges.filter((e) => e.target === nid).map((e) => by(e.source)), callees = data.edges.filter((e) => e.source === nid).map((e) => by(e.target));
    const code = h("div", { class: "code" });
    openDrawer(head(label(n)), h("p", { class: "sub mono" }, n.kind === "folder" ? n.file : `${n.file}${n.kind === "file" ? "" : ":" + n.line}`), n.functions > 0 && h("p", { class: "sub" }, `${num(n.functions)} hàm`),
      n.findings.map((f) => h("div", {}, sev(f.severity), " ", h("a", { href: `#/lo-hong/${id}?f=${f.id}` }, f.title))),
      callers.length > 0 && h("div", {}, h("h3", {}, "Được gọi từ"), h("ul", {}, callers.map(jump))), callees.length > 0 && h("div", {}, h("h3", {}, "Gọi tới"), h("ul", {}, callees.map(jump))),
      n.kind === "file" && h("div", {}, h("button", { onclick: () => { level = "function"; focus = search.value = n.file; load(); } }, "Xem các hàm trong file")), n.kind !== "folder" && code);
    if (n.kind === "folder") return;
    try { code.replaceChildren(codeLines(await get(`/scans/${id}/code?${new URLSearchParams({ path: n.file, start: n.line, end: Math.min(n.end, n.line + 150) })}`))); } catch (e) { code.replaceChildren(problem(e)); }
  }
  function listAll() {
    if (!data) return;
    const rows = data.nodes.toSorted((a, b) => b.findings.length - a.findings.length || a.file.localeCompare(b.file));
    openDrawer(head("Danh sách"), h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Tên"), h("th", {}, "Lỗi"))), h("tbody", {}, rows.map((n) => h("tr", {}, h("td", {}, h("button", { class: "link", onclick: () => pick(n.id) }, level === "file" ? n.file : label(n))), h("td", { class: "num" }, n.findings.length || ""))))));
  }
  const scheme = matchMedia("(prefers-color-scheme: dark)");
  scheme.addEventListener("change", load);
  await load();
  return () => { scheme.removeEventListener("change", load); cy?.destroy(); };
}
