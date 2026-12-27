"""IR chung cho mọi ngôn ngữ. Bộ phân tích luồng dữ liệu chỉ cần viết một lần cho các nút ở đây.

Mỗi nút nhớ dòng (từ 1) và khoảng byte [a, b) trong nội dung UTF-8 đã đổi CRLF thành LF.
"""
import io
import pickle
from dataclasses import dataclass, field


class Node:
    __slots__ = ("line", "a", "b")
    fields: tuple[str, ...] = ()

    def __init__(self, line, a, b, *values):
        self.line, self.a, self.b = line, a, b
        for name, value in zip(self.fields, values, strict=True):
            setattr(self, name, value)

    def __reduce__(self):
        return self.__class__, (self.line, self.a, self.b, *[getattr(self, f) for f in self.fields])

    def __repr__(self):
        return f"{type(self).__name__}({', '.join(repr(getattr(self, f)) for f in self.fields)})"


# ---- biểu thức ----
class Name(Node): __slots__ = fields = ("id",)
class Const(Node): __slots__ = fields = ("value",)              # str, int, float, bool, None
class Regex(Node): __slots__ = fields = ("pattern",)
class Attr(Node): __slots__ = fields = ("obj", "name")
class Index(Node): __slots__ = fields = ("obj", "key")
class Call(Node): __slots__ = fields = ("func", "args", "kwargs", "kind")   # kind: "", "new", "tag"
class Star(Node): __slots__ = fields = ("value",)
class Concat(Node): __slots__ = fields = ("parts", "style")     # f, tpl, +, %, format, sprintf
class Seq(Node): __slots__ = fields = ("items", "kind")         # list, tuple, set
class Map(Node): __slots__ = fields = ("items",)                # [(khóa str | biểu thức | None, giá trị)]
class Cond(Node): __slots__ = fields = ("test", "then", "other")
class Bool(Node): __slots__ = fields = ("op", "items")          # and, or
class Not(Node): __slots__ = fields = ("value",)
class Cmp(Node): __slots__ = fields = ("op", "left", "right")   # == != in "not in" < is "is not"
class Bin(Node): __slots__ = fields = ("op", "left", "right")
class Let(Node): __slots__ = fields = ("target", "value")       # gán bên trong biểu thức
class Lambda(Node): __slots__ = fields = ("func",)              # qualname của hàm lồng
class ClassRef(Node): __slots__ = fields = ("cls",)
class Comp(Node): __slots__ = fields = ("clauses", "elts")      # clauses: ("for", đích, nguồn) | ("if", điều kiện)
class Other(Node): __slots__ = fields = ("children",)


# ---- câu lệnh ----
class Assign(Node): __slots__ = fields = ("target", "value", "aug")
class Eval(Node): __slots__ = fields = ("value",)
class Return(Node): __slots__ = fields = ("value",)
class Raise(Node): __slots__ = fields = ("value",)
class If(Node): __slots__ = fields = ("test", "body", "orelse")
class Loop(Node): __slots__ = fields = ("target", "iter", "test", "body")
class Try(Node): __slots__ = fields = ("body", "handlers", "final")
class With(Node): __slots__ = fields = ("items", "body")        # [(biểu thức, đích | None)]
class Jump(Node): __slots__ = fields = ()                       # break, continue


@dataclass(slots=True)
class Param:
    name: str
    default: Node | None = None
    ann: str = ""
    ann_expr: Node | None = None
    decorators: list = field(default_factory=list)
    star: bool = False


@dataclass(slots=True)
class Func:
    qual: str
    name: str
    cls: str | None
    params: list[Param]
    body: list
    line: int
    end_line: int
    a: int
    b: int
    kind: str = "function"                  # function, method, module, lambda
    decorators: list = field(default_factory=list)
    parent: str | None = None               # hàm bao ngoài, để biết biến đóng


@dataclass(slots=True)
class Cls:
    qual: str
    name: str
    bases: list[str]
    line: int
    end_line: int
    methods: dict[str, str] = field(default_factory=dict)
    attrs: dict[str, Node] = field(default_factory=dict)
    decorators: list = field(default_factory=list)
    ctor_params: list = field(default_factory=list)


@dataclass(slots=True)
class Module:
    path: str
    lang: str
    funcs: dict[str, Func] = field(default_factory=dict)
    classes: dict[str, Cls] = field(default_factory=dict)
    imports: dict[str, tuple[str, str | None]] = field(default_factory=dict)  # tên -> (module, thành phần)
    stars: list[str] = field(default_factory=list)
    namespace: str = ""
    errors: int = 0
    loc: int = 0


MODULE = "<module>"


def walk(node):
    """Duyệt mọi nút IR bên trong một nút, danh sách hoặc bộ."""
    stack = [node]
    while stack:
        x = stack.pop()
        if isinstance(x, Node):
            yield x
            stack.extend(reversed([getattr(x, f) for f in x.fields]))
        elif isinstance(x, (list, tuple)):
            stack.extend(reversed(x))
        elif isinstance(x, dict):
            stack.extend(reversed(list(x.values())))


class _SafeUnpickler(pickle.Unpickler):
    """Bộ nhớ đệm chỉ được phép chứa các lớp của chính module này."""

    def find_class(self, module, name):
        if module == __name__ and "." not in name:
            return globals()[name]
        raise pickle.UnpicklingError(f"{module}.{name} không được phép")


def dumps(m: Module) -> bytes:
    return pickle.dumps(m, protocol=5)


def loads(data: bytes) -> Module:
    return _SafeUnpickler(io.BytesIO(data)).load()
