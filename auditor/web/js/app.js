// Điều hướng theo #/màn-hình/mã-lần-quét và khung chung.
import { ApiError, PLACE, VERSION, get, h, hint, icon, loading, problem } from "./core.js";

const VIEWS = { moi: "new", quet: "live", "tong-quan": "overview", "lo-hong": "findings", "ban-do": "map", "lich-su": "history", "cai-dat": "settings" };
const NAV = [["moi", "Kiểm toán mới", "scan"], ["tong-quan", "Tổng quan", "chart"], ["lo-hong", "Lỗ hổng và vá lỗi", "bug"], ["ban-do", "Bản đồ mã nguồn", "map"],
  ["lich-su", "Lịch sử và báo cáo", "clock"], ["cai-dat", "Cài đặt", "gear"]];
const NEEDS_SCAN = new Set(["tong-quan", "lo-hong", "ban-do", "quet"]);
const main = document.getElementById("noi-dung"), nav = document.getElementById("nav"), top = document.getElementById("top");
let leave = () => {}, turn = 0, scan = null;

export const go = (hash) => { location.hash = hash; };

/** Đổi phần sau dấu ? mà không dựng lại màn hình. */
export function setQuery(q) {
  const base = location.hash.split("?")[0];
  const text = new URLSearchParams(Object.entries(q).filter(([, v]) => v)).toString();
  history.replaceState(null, "", base + (text ? "?" + text : ""));
}

function drawNav(view) {
  const id = scan?.id;
  nav.replaceChildren(h("div", { class: "brand" }, h("img", { src: "/static/icon.svg", alt: "" }), h("span", {}, "AI Security Auditor")),
    ...NAV.map(([key, label, ic]) => {
      const locked = NEEDS_SCAN.has(key) && !id;
      const a = h("a", { href: locked ? null : `#/${key}${NEEDS_SCAN.has(key) ? "/" + id : ""}`, "aria-disabled": locked && "true",
        "aria-current": (key === view || key === "moi" && view === "quet") && "page" }, icon(ic), h("span", {}, label));
      return matchMedia("(width < 1100px)").matches ? hint(a, label) : a;
    }),
    h("div", { class: "opened" }, scan ? [h("span", { class: "sub" }, "Dự án đang mở"), h("b", {}, scan.project.name)] : h("span", { class: "sub" }, "Chưa mở dự án nào"),
      h("div", { class: "sub" }, `Phiên bản ${VERSION}`)));
}

/** Nơi mã nguồn có thể đi tới, luôn hiện ở góc phải trên. */
export async function drawPrivacy(sending = false) {
  const box = document.getElementById("privacy");
  if (!box) return;
  const ai = await get("/settings/ai").catch(() => null);
  if (!ai) return;
  const allowed = ai.place !== "local" && scan && !scan.project.offline_only;
  const text = !allowed ? "Offline, mã không rời máy" : sending ? `Đang gửi mã tới ${ai.host}` : `Được phép gửi mã tới ${ai.host}`;
  box.className = "privacy" + (allowed ? " out" : "");
  box.replaceChildren(icon(allowed ? "send" : "shield"), h("span", {}, text));
  hint(box, allowed ? `${ai.model} chạy ở máy chủ ${PLACE[ai.place]}. Tắt trong Cài đặt.` : "Không có mã nguồn nào được gửi ra khỏi máy này.");
}

export function title(text, ...right) {
  document.title = `${text} | AI Security Auditor`;
  top.replaceChildren(h("h1", {}, text), h("div", { class: "right" }, right, h("span", { id: "privacy", class: "privacy", tabindex: 0 })));
  drawPrivacy();
}

export async function loadScan(id) {
  scan = await get(`/scans/${id}`);
  sessionStorage.setItem("scan", id);
  return scan;
}

async function route() {
  const mine = ++turn;
  leave(); leave = () => {};
  const [path, query] = location.hash.slice(2).split("?");
  const [view = "moi", id = ""] = path.split("/").map(decodeURIComponent);
  if (!VIEWS[view]) return go("#/moi");
  main.replaceChildren(loading());
  try {
    if (NEEDS_SCAN.has(view)) {
      if (!id) return go("#/moi");
      await loadScan(id);
    } else if (!scan) {
      const last = sessionStorage.getItem("scan") ?? (await get("/projects")).find((p) => p.last_scan)?.last_scan.id;
      if (last) await loadScan(last).catch(() => sessionStorage.removeItem("scan"));
    }
    const mod = await import(`./views/${VIEWS[view]}.js`);
    if (mine !== turn) return;
    drawNav(view);
    const alive = () => mine === turn;
    const off = await mod.show(main, { id, scan, query: new URLSearchParams(query), alive });
    if (alive()) leave = off ?? leave; else off?.();
  } catch (e) {
    if (mine !== turn) return;
    if (!(e instanceof ApiError)) console.error(e);
    if (e.status === 404) { sessionStorage.removeItem("scan"); scan = null; }
    drawNav(view);
    title("Không mở được màn hình này");
    main.replaceChildren(problem(e instanceof ApiError ? e : new Error("Giao diện gặp lỗi. " + e.message), route));
  }
}

addEventListener("hashchange", () => { route(); main.focus({ preventScroll: true }); scrollTo(0, 0); });
matchMedia("(width < 1100px)").addEventListener("change", () => drawNav(location.hash.slice(2).split(/[/?]/)[0]));
if (!location.hash.startsWith("#/")) history.replaceState(null, "", "#/moi");
route();
