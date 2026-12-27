"""Dữ liệu vẽ bản đồ mã nguồn: theo file, theo hàm, hoặc quanh một file."""
from collections import defaultdict

import networkx as nx

from ..config import SEVERITIES
from ..index.callgraph import load


def build(conn, scan_id: str, level: str, focus: str, limit: int) -> dict:
    g = load(conn, scan_id)
    live = conn.execute("SELECT f.id, f.severity, f.title_vi, f.symbol_id, fi.path FROM findings f JOIN files fi ON fi.id=f.file_id "
                        "WHERE f.scan_id=? AND f.verdict='confirmed' AND f.state='open'", (scan_id,)).fetchall()
    marks, titles = defaultdict(list), {}
    for r in live:
        marks[r["symbol_id"] if level == "function" else r["path"]].append(r)
        titles[r["id"]] = r["title_vi"]
    hot_nodes, hot_edges = _paths(conn, scan_id, g, level)
    if level == "file":
        g = _by_file(conn, scan_id, g)
    total = len(g)
    if focus:
        near = {n for n, d in g.nodes(data=True) if focus in (d["file"], d["name"])}
        for n in list(near):
            near |= set(g.successors(n)) | set(g.predecessors(n))
        g = g.subgraph(near)
    elif hot_nodes | set(marks):      # mặc định chỉ vẽ vùng quanh lỗi đã xác minh
        near = {n for n in hot_nodes | set(marks) if n in g}
        for n in list(near):
            near |= set(g.successors(n)) | set(g.predecessors(n))
        g = g.subgraph(near)
    grouped = False
    if len(g) > limit:
        if level == "file":
            g, grouped = _by_folder(g, limit), True
            hot_nodes, hot_edges = set(), set()
        else:
            rank = sorted(g, key=lambda n: (n not in marks, n not in hot_nodes, -g.degree(n)))
            g = g.subgraph(rank[:limit])
    nodes = []
    for n, d in g.nodes(data=True):
        found = marks.get(n, [])
        nodes.append({"id": str(n), "label": d["name"].rsplit("/", 1)[-1] if level == "file" else d["name"], "file": d["file"], "line": d["line"],
                      "end": d["end"], "kind": d["kind"], "functions": d.get("functions", 0), "hot": n in hot_nodes,
                      "findings": [{"id": r["id"], "title": r["title_vi"], "severity": r["severity"]} for r in found],
                      "worst": min((r["severity"] for r in found), key=SEVERITIES.index, default=None)})
    edges = [{"source": str(a), "target": str(b), "count": d.get("count", 1), "sure": d["sure"], "hot": (a, b) in hot_edges, "line": d.get("line")}
             for a, b, d in g.edges(data=True) if a != b]
    return {"level": "folder" if grouped else level, "nodes": nodes, "edges": edges, "total": total, "shown": len(nodes)}


def _paths(conn, scan_id: str, g, level: str) -> tuple[set, set]:
    """Hàm (hoặc file) và cạnh nằm trên đường đi của các lỗi đã xác minh."""
    places = defaultdict(list)
    for n, d in g.nodes(data=True):
        places[d["file"]].append((d["line"], d["end"], n))
    chains = defaultdict(list)
    for r in conn.execute("SELECT st.finding_id, st.path, st.line FROM finding_steps st JOIN findings f ON f.id=st.finding_id WHERE f.scan_id=? "
                          "AND f.verdict='confirmed' AND f.state='open' AND st.role!='guard' ORDER BY st.finding_id, st.ord", (scan_id,)):
        if level == "file":
            chains[r["finding_id"]].append(r["path"])
        else:
            inside = [(b - a, n) for a, b, n in places[r["path"]] if a <= r["line"] <= b]
            if inside:
                chains[r["finding_id"]].append(min(inside)[1])
    nodes, edges = set(), set()
    for chain in chains.values():
        nodes |= set(chain)
        for a, b in zip(chain, chain[1:]):
            edges |= {(a, b), (b, a)}      # giá trị có thể đi theo tham số hoặc theo kết quả trả về
    return nodes, edges


def _by_file(conn, scan_id: str, g):
    out = nx.DiGraph()
    for r in conn.execute("SELECT f.path, f.loc, COUNT(s.id) n FROM files f LEFT JOIN symbols s ON s.file_id=f.id AND s.kind!='module' "
                          "WHERE f.scan_id=? AND f.lang IS NOT NULL AND f.status!='skipped' GROUP BY f.id", (scan_id,)):
        out.add_node(r["path"], name=r["path"], kind="file", line=1, end=r["loc"] or 1, file=r["path"], functions=r["n"])
    for a, b, d in g.edges(data=True):
        x, y = g.nodes[a]["file"], g.nodes[b]["file"]
        if x != y and x in out and y in out:
            old = out.get_edge_data(x, y, {"count": 0, "sure": False})
            out.add_edge(x, y, count=old["count"] + 1, sure=old["sure"] or d["sure"], line=d["line"])
    return out


def _by_folder(g, limit: int):
    """Gộp theo thư mục, bỏ dần tầng sâu nhất cho tới khi vừa số nút."""
    depth = max(n.count("/") for n in g)
    while depth > 1 and len({"/".join(n.split("/")[:depth]) for n in g}) > limit:
        depth -= 1
    out = nx.DiGraph()
    def top(n):
        return "/".join(n.split("/")[:-1][:depth]) or "."
    for n in g:
        k = top(n)
        if k not in out:
            out.add_node(k, name=k, kind="folder", line=1, end=1, file=k, functions=0)
        out.nodes[k]["functions"] += g.nodes[n]["functions"]
    for a, b, d in g.edges(data=True):
        x, y = top(a), top(b)
        old = out.get_edge_data(x, y, {"count": 0, "sure": False})
        out.add_edge(x, y, count=old["count"] + d["count"], sure=old["sure"] or d["sure"])
    return out.subgraph(sorted(out, key=lambda n: -out.degree(n))[:limit])
