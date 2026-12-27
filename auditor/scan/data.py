"""Truy vấn dữ liệu: đọc câu SQL và lời gọi ORM để biết bảng nào, lọc theo cột nào, có gắn với chủ sở hữu không."""
import re
from dataclasses import dataclass

from ..index import ir
from ..index.project import NAMESPACED
from ..index.tables import is_owner, singular, snake
from .values import Proof, Val

_VERB = re.compile(r"^[\s(]*(select|insert|update|delete|replace|merge)\b", re.I)
_TABLES = re.compile(r"\b(?:from|join|update|into)\s+([\w.\"`\[\]]+)(?:\s+(?:as\s+)?(?!where\b|set\b|on\b|join\b|left\b|inner\b|order\b|values\b)(\w+))?", re.I)
_WHERE = re.compile(r"\bwhere\b(.*?)(?:\bgroup\s+by\b|\border\s+by\b|\blimit\b|\breturning\b|$)", re.I | re.S)
_HOLD = r"(\?\d*|%s|%\(\w+\)s|\$\d+|:\w+|@\w+|\0)"
_COND = re.compile(r"([\w.\"`\[\]]+)\s*(?:=|\bin\b\s*\(?|\bis\b)\s*'?" + _HOLD, re.I)
_ANY = re.compile(_HOLD)
_ID = re.compile(r"(^|_)(id|uuid|guid|pk|code|slug|number|no|ref|key)$")

ORM_READ = {"get", "filter", "filter_by", "get_or_404", "first_or_404", "find", "findOne", "findById", "findByPk", "findUnique",
            "findFirst", "findOneBy", "findOneOrFail", "findMany", "findAll", "findBy", "exclude", "where", "one", "one_or_none"}
ORM_WRITE = {"create", "save", "insert", "update", "delete", "destroy", "remove", "insertOne", "insertMany", "updateOne", "updateMany",
             "deleteOne", "deleteMany", "findByIdAndUpdate", "findByIdAndDelete", "findByIdAndRemove", "findOneAndUpdate",
             "findOneAndDelete", "bulkCreate", "bulk_create", "upsert", "get_or_create", "update_or_create", "replaceOne", "softDelete"}
_GETS = {"first", "firstOrFail", "get", "find", "findOrFail", "findById", "getById", "getReferenceById", "getOne", "value", "sole", "First",
         "FirstOrDefault", "Single", "SingleOrDefault", "Find", "ToList", "Any"}
_CHANGES = {"update", "delete", "destroy", "create", "insert", "insertGetId", "save", "saveAll", "saveAndFlush", "deleteById", "Add",
            "AddRange", "Remove", "ExecuteDelete", "ExecuteUpdate"}
_BY_KEY = {"find", "findOrFail", "findById", "getById", "getReferenceById", "getOne", "Find", "deleteById", "destroy", "existsById"}
_BY_ID = {"findById", "findByPk", "get_or_404", "findByIdAndUpdate", "findByIdAndDelete", "findByIdAndRemove"}


def name_of(path: str) -> str:
    return path.rsplit(".", 1)[-1]


@dataclass(eq=False, slots=True)
class Query:
    """Một truy vấn lấy bản ghi theo mã từ yêu cầu, trên bảng có chủ sở hữu."""
    table: str
    owner_col: str
    rel: str
    line: int
    table_file: str
    table_line: int
    proof: Proof | None = None
    unsure: str = ""
    verb: str = "select"


class DataAccess:
    def owner_of(self, v: Val, name: str):
        return v.rows if v.rows is not None and is_owner(name) else None

    def data_call(self, path, obj, name, args, kwargs, n, s, fr) -> Val | None:
        """Trả về giá trị nếu đây là lời gọi cơ sở dữ liệu, None nếu không phải."""
        if name is None:
            if path in ("django.shortcuts.get_object_or_404", "django.shortcuts.get_list_or_404") and args:
                table = self.table_of(args[0])
                return self.orm(table, "get", args[1:], kwargs, n, s, fr) if table else None
            return None
        first = args[0] if args else None
        text = first.text if first is not None else None
        if text is None and first is not None and first.fields and "text" in first.fields:
            args = [first.fields["text"], *([first.fields["values"]] if "values" in first.fields else [])]
            text = args[0].text
        if text is not None and _VERB.match(text) and fr.lang.sinks(path):
            return self.sql(text, args[0], args[1:], kwargs, n, s, fr, path)
        if obj is None:
            return None
        stmt = obj.args.get("sql") if isinstance(obj.args, dict) else None
        if stmt and name == "execute" and args:          # PDO: prepare() trước, giá trị ràng buộc tới sau
            got = self.sql(stmt[0], stmt[1], args, kwargs, n, s, fr, path)
            s.facts[obj.vid] = obj.copy(rows=got.rows)
            return got
        table = self.table_of(obj)
        if not fr.js and fr.rel and self.p.files[fr.rel].lang in NAMESPACED:
            return self.builder(table, obj, name, args, n, s, fr)
        if table and (name in ORM_READ or name in ORM_WRITE):
            return self.orm(table, name, args, kwargs, n, s, fr)
        if name in ("add", "delete", "merge") and (obj.path or "").endswith("session") and args or name in ("save", "delete", "destroy") and (
                obj.rows is not None or obj.ref and obj.ref[0] == "i" and self.table_of(obj)):
            fr.writes.append((fr.rel, n.line, bool(s.auth)))
            return Val(opaque="kết quả ghi dữ liệu")
        if (obj.path or "").endswith("session") and name == "get" and len(args) > 1 and self.table_of(args[0]):
            return self.orm(self.table_of(args[0]), "get", args[1:], {}, n, s, fr)
        return None

    # ---- Eloquent, Entity Framework, Spring Data ----
    def builder(self, table, obj, name, args, n, s, fr) -> Val | None:
        """Chuỗi where(...)->where(...)->first(): gom điều kiện lại, tới lệnh lấy bản ghi mới xét."""
        word = name.removesuffix("Async")
        if word == "SaveChanges" or word in ("save", "saveAndFlush", "saveAll", "delete", "deleteById", "forceDelete") and (
                table or obj.rows is not None):
            fr.writes.append((fr.rel, n.line, bool(s.auth)))
        if name in ("authorize", "authorizeForUser") and any(a.rows is not None for a in args):       # Policy của Laravel
            for a in args:
                if a.rows is not None:
                    a.rows.proof = a.rows.proof or Proof("ownership_check", fr.rel, n.line)
            return Val(const=True)
        fetched = isinstance(obj.args, dict) and obj.args.get("row")       # đã là bản ghi, không còn là câu truy vấn
        if table is None or fetched and word not in _CHANGES:
            return None
        conds = list(obj.args.get("conds", ())) if isinstance(obj.args, dict) else []
        first = args[0] if args else None
        if first is not None and first.ref and first.ref[0] == "f":
            conds += self.lambda_conds(table, first.ref, s, fr)
        elif word in _BY_KEY and first is not None:
            conds.append((table, "id", first))
        elif word == "where" and first is not None and isinstance(first.const, str) and len(args) > 1:
            conds.append((table, first.const, args[-1]))
        elif word == "where" and first is not None and first.fields:
            conds += [(table, k, v) for k, v in first.fields.items()]
        elif re.match(r"where[A-Z]", word) and args and not word.endswith(("Raw", "In", "Null")):      # whereUserId($x)
            conds.append((table, snake(word[5:]), args[0]))
        if word in _GETS or word in _CHANGES:
            if word in _CHANGES:
                fr.writes.append((fr.rel, n.line, bool(s.auth)))
            made = word in ("create", "insert", "Add", "save", "saveAll", "saveAndFlush", "insertGetId", "AddRange")
            q = None if made else self.ownership([(t, c, s.see(v)) for t, c, v in conds], n, s, fr, "update" if word in _CHANGES else "select")
            return Val(opaque="dữ liệu đọc từ cơ sở dữ liệu", rows=q or obj.rows, args={"table": table, "row": True})
        return Val(opaque=table.name, args={"table": table, "conds": conds})

    def lambda_conds(self, table, ref, s, fr) -> list:
        """o => o.Id == id && o.UserId == toi: lấy các vế so sánh nối bằng &&."""
        fn = self.p.files[ref[1]].module.funcs[ref[2]]
        if len(fn.body) != 1 or not isinstance(fn.body[0], ir.Return) or not fn.params:
            return []
        out, todo = [], [fn.body[0].value]
        while todo:
            x = todo.pop()
            if isinstance(x, ir.Bool) and x.op == "and":
                todo += x.items
            elif isinstance(x, ir.Cmp) and x.op == "==":
                for a, b in ((x.left, x.right), (x.right, x.left)):
                    if isinstance(a, ir.Attr) and isinstance(a.obj, ir.Name) and a.obj.id == fn.params[0].name:
                        out.append((table, a.name, self.x(b, s, fr)))
        return out

    # ---- SQL ----
    def sql(self, text: str, stmt: Val, rest, kwargs, n, s, fr, path) -> Val:
        verb = _VERB.match(text).group(1).lower()
        if verb != "select":
            fr.writes.append((fr.rel, n.line, bool(s.auth)))
        result = Val(path=f"{path}()", opaque="dữ liệu đọc từ cơ sở dữ liệu")
        names = {}
        for m in _TABLES.finditer(text):
            t = self.p.tables.get(singular(m.group(1)))
            for alias in (m.group(2), singular(m.group(1))):
                if alias:
                    names[alias.lower()] = t
        known = [t for t in names.values() if t]
        if verb == "insert" or not known:
            return result
        where = _WHERE.search(text)
        inside = [v for v in stmt.parts or [] if isinstance(v, Val)]
        conds = []
        for m in _COND.finditer(text, where.start(1), where.end(1)) if where else ():
            col = m.group(1).replace('"', "").replace("`", "").strip("[]")
            alias, _, bare = col.rpartition(".")
            table = names.get(singular(alias)) or names.get(alias.lower()) if alias else next(
                (t for t in known if bare in t.columns), known[0])
            conds.append((table, bare, self.bound(m.group(2), text, m.start(2), inside, rest, kwargs, s)))
        q = self.ownership(conds, n, s, fr, verb)
        result.rows = q
        if name_of(path) == "prepare":
            result.args = {"sql": (text, stmt)}
        return result

    def bound(self, mark: str, text: str, pos: int, inside, rest, kwargs, s) -> Val | None:
        """Giá trị được ràng buộc vào một chỗ giữ chỗ trong câu SQL."""
        if mark == "\0":
            i = text.count("\0", 0, pos)
            return s.see(inside[i]) if i < len(inside) else None
        rest = [r for r in rest if not (r.ref or re.search(r"Mapper|Extractor", r.path or ""))]     # JdbcTemplate: RowMapper không phải tham số
        box = rest[0] if rest else next((kwargs[k] for k in ("params", "parameters", "values", "args", "replacements", "bind", "vars")
                                         if k in kwargs), None)
        if box is None:
            return None
        box = self.contents(s.see(box), s)
        if box.fields is not None and "replacements" in box.fields:
            box = self.contents(s.see(box.fields["replacements"]), s)
        named = re.match(r"[:@](\w+)|%\((\w+)\)s", mark)
        if named:
            got = (box.fields or {}).get(named.group(1) or named.group(2)) or (box.fields or {}).get(mark)
            return s.see(got) if got is not None else None
        if mark[0] == "$":
            i = int(mark[1:]) - 1
        else:
            i = sum(1 for m in _ANY.finditer(text, 0, pos) if m.group(1) != "\0")
        items = box.items if box.items is not None else rest if box.elem is None else None
        if items is None:
            return s.see(box.elem) if box.elem is not None else None
        return s.see(items[i]) if i < len(items) else None

    # ---- ORM ----
    def table_of(self, v: Val):
        """Bảng mà một lớp model hoặc tên model trỏ tới."""
        if v.ref and v.ref[0] in ("c", "i") and self.p.files[v.ref[1]].lang == "java":     # interface DonHangRepo extends JpaRepository<DonHang, Long>
            bases = " ".join(self.p.files[v.ref[1]].module.classes[v.ref[2]].bases)
            m = re.search(r"Repository<\s*(\w+)", bases)
            return self.p.tables.get(singular(m.group(1))) if m else None
        if v.ref and v.ref[0] in ("c", "i"):
            cls = v.ref[2].rsplit(".", 1)[-1]
            outer = self.outer_bases(*v.ref[1:])
            if any(re.search(r"Model|Base|Document|DeclarativeBase", b) for b in outer) or singular(cls) in self.p.tables:
                return self.p.tables.get(singular(cls))
            return None
        if v.args and isinstance(v.args, dict) and v.args.get("table"):
            return v.args["table"]
        m = re.search(r"(?:^|\.)(?:prisma|db|models)\.(\w+)$", v.path or "") or re.search(
            r"(?:mongoose\.model|sequelize\.define|Sequelize\(\)\.define|getRepository|InjectModel)\(\)$", v.path or "")
        if m and m.groups():
            return self.p.tables.get(singular(m.group(1)))
        if m and v.args and v.args[0]:
            head = v.args[0][0]
            name = head.const if head.is_const else head.ref[2] if head.ref and head.ref[0] == "c" else None
            return self.p.tables.get(singular(str(name))) if name else None
        return None

    def model_call(self, fv: Val, name, args, kwargs, n, s, fr) -> Val | None:
        table = self.table_of(fv)
        if table is None:
            return None
        return Val(ref=("i", *fv.ref[1:]), fields=dict(kwargs) or dict((args[0].fields or {}) if args else {}), at=(fr.rel, n.line))

    def manager(self, table) -> Val:
        return Val(args={"table": table}, opaque=table.name)

    def orm(self, table, name, args, kwargs, n, s, fr) -> Val:
        if name in ORM_WRITE:
            fr.writes.append((fr.rel, n.line, bool(s.auth)))
        fields: dict[str, Val] = dict(kwargs)
        first = args[0] if args else None
        if first is not None:
            f = first.fields
            if f is not None:
                inner = f.get("where") or f.get("filter")
                fields |= (inner.fields or {}) if inner is not None else f
            elif name in _BY_ID or name == "get" and first.cond is None and not first.is_const:
                fields["id"] = first
        for a in args:
            if a.args and isinstance(a.args, dict) and "column" in a.args:       # filter(Order.id == x)
                fields[a.args["column"]] = a.args["value"]
        conds = [(table, snake(k.lstrip("_")).removesuffix("__exact").replace("pk", "id") if k.lstrip("_") in ("pk", "id", "id__exact")
                  else k.removesuffix("__id"), s.see(v)) for k, v in fields.items() if isinstance(v, Val)]
        q = None
        if name not in ("create", "insert", "insertOne", "insertMany", "bulkCreate", "bulk_create", "save"):
            q = self.ownership(conds, n, s, fr, "update" if name in ORM_WRITE else "select")
        out = Val(opaque="dữ liệu đọc từ cơ sở dữ liệu", rows=q, args={"table": table})
        return out

    # ---- quyền sở hữu ----
    def ownership(self, conds, n, s, fr, verb) -> Query | None:
        owned = [c for c in conds if c[2] is not None and c[0] is not None and is_owner(c[1])]
        for table, col, v in owned:
            if v.ident:
                proof = Proof("ownership_check", fr.rel, self.line_of(col, n, fr))
                s.owned[table.name] = proof
                return self.idor(conds, table, n, s, fr, verb, proof) or Query(
                    table.name, col, fr.rel, n.line, table.file, table.line, proof)
        for table, col, v in conds:
            if v is None or table is None or not table.owner or not (_ID.search(snake(col)) or is_owner(col)):
                continue
            if any(t.src.cat == "remote" for t in v.taints):
                return self.idor([(table, col, v)], table, n, s, fr, verb, s.owned.get(table.name), bool(owned))
        return None

    def idor(self, conds, table, n, s, fr, verb, proof, other_owner=False) -> Query | None:
        ids = [(t, c, v) for t, c, v in conds if v is not None and v.taints and any(x.src.cat == "remote" for x in v.taints)
               and (_ID.search(snake(c)) or is_owner(c))]
        if not ids or not table.owner:
            return None
        q = Query(table.name, table.owner, fr.rel, n.line, table.file, table.line, proof, verb=verb)
        if other_owner and not is_owner(ids[0][1]):
            q.unsure = "truy vấn có lọc theo cột chủ sở hữu nhưng chưa rõ giá trị có phải người đang đăng nhập không"
        elif self.route is not None and not self.route.auth and re.search(r"log-?_?in|sign-?_?(in|up)|regist", self.route.path, re.I):
            q.unsure = "đây là bước đăng nhập hoặc đăng ký, lúc này chưa có người đăng nhập để so"
        self.sink("idor", ids[0][2], n, s, fr, f"bảng {table.name}", q)
        return q

    def line_of(self, col: str, n, fr) -> int:
        """Dòng thật sự chứa điều kiện chủ sở hữu trong một câu lệnh dài nhiều dòng."""
        f = self.p.files[fr.rel]
        for no in range(n.line, self.end_line(fr.rel, n) + 1):
            if col in f.lines[no - 1]:
                return no
        return n.line

    def column_compare(self, a: Val, b: Val):
        """Order.id == x trong SQLAlchemy là một điều kiện truy vấn, không phải phép so sánh Python."""
        if a.args and isinstance(a.args, dict) and "model_column" in a.args:
            return Val(args={"column": a.args["model_column"], "value": b}, opaque="điều kiện truy vấn")
        return None

    def model_attr(self, v: Val, name: str) -> Val | None:
        table = self.table_of(v) if v.ref and v.ref[0] == "c" else None
        if table is None:
            return None
        if name in ("objects", "query"):
            return self.manager(table)
        if name in table.columns:
            return Val(args={"model_column": name, "table": table}, opaque=name)
        return None

