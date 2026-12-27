"""Đồ thị lời gọi dựng lại từ SQLite."""
import networkx as nx


def load(conn, scan_id: str) -> nx.DiGraph:
    g = nx.DiGraph()
    for r in conn.execute("SELECT s.id, s.qualname, s.kind, s.start_line, s.end_line, f.path FROM symbols s JOIN files f ON f.id=s.file_id "
                          "WHERE s.scan_id=?", (scan_id,)):
        g.add_node(r["id"], name=r["qualname"], kind=r["kind"], line=r["start_line"], end=r["end_line"], file=r["path"])
    for r in conn.execute("SELECT caller_id, callee_id, line, confidence FROM call_edges WHERE scan_id=? AND callee_id IS NOT NULL", (scan_id,)):
        g.add_edge(r["caller_id"], r["callee_id"], line=r["line"], sure=r["confidence"] == "exact")
    return g
