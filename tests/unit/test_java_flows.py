"""Java: Spring, Servlet, JDBC, JPA và kết luận phải có."""
import pytest

HEAD = """package demo;
import java.nio.file.*;
import java.sql.*;
import java.util.*;
import java.io.File;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api")
class DemoController {
  private static final Set<String> COLS = Set.of("name", "price");
  private static final Path BASE = Paths.get("/data").normalize();
  private final JdbcTemplate jdbc;
  private Connection conn;
  DemoController(JdbcTemplate jdbc) { this.jdbc = jdbc; }
"""


def handler(code: str, params='@RequestParam String q', returns="Object") -> str:
    return HEAD + f'  @GetMapping("/x")\n  public {returns} x({params}) throws Exception {{\n' + code + "\n  }\n}\n"


CASES = {
    "nối SQL": ('Statement st = conn.createStatement();\nreturn st.executeQuery("SELECT * FROM t WHERE a=\'" + q + "\'");', [("sqli", "confirmed")]),
    "PreparedStatement": ('PreparedStatement st = conn.prepareStatement("SELECT * FROM t WHERE a=?");\nst.setString(1, q);\nreturn st.executeQuery();', []),
    "JdbcTemplate nối chuỗi": ('return jdbc.queryForList("SELECT * FROM t WHERE a=" + q);', [("sqli", "confirmed")]),
    "JdbcTemplate tham số": ('return jdbc.queryForList("SELECT * FROM t WHERE a=?", q);', []),
    "String.format": ('String sql = String.format("SELECT * FROM t WHERE a=\'%s\'", q);\nreturn jdbc.queryForList(sql);', [("sqli", "confirmed")]),
    "StringBuilder": ('StringBuilder sb = new StringBuilder("SELECT * FROM t WHERE a=");\nsb.append(q).append(" LIMIT 5");\nreturn jdbc.queryForList(sb.toString());', [("sqli", "confirmed")]),
    "parseInt": ('int id = Integer.parseInt(q);\nreturn jdbc.queryForList("SELECT * FROM t WHERE a=" + id);', [("sqli", "safe")]),
    "danh sách cho phép": ('if (!COLS.contains(q)) throw new IllegalArgumentException();\nreturn jdbc.queryForList("SELECT * FROM t ORDER BY " + q);', [("sqli", "safe")]),
    "switch": ('String c;\nswitch (q) { case "a": c = "name"; break; default: c = "price"; }\nreturn jdbc.queryForList("SELECT * FROM t ORDER BY " + c);', [("sqli", "safe")]),
    "matches": ('if (!q.matches("[a-z_]+")) return null;\nreturn jdbc.queryForList("SELECT * FROM t ORDER BY " + q);', [("sqli", "safe")]),
    "equals": ('if (!"name".equals(q)) return null;\nreturn jdbc.queryForList("SELECT * FROM t ORDER BY " + q);', [("sqli", "safe")]),
    "exec qua sh": ('Runtime.getRuntime().exec(new String[]{"sh", "-c", "ping " + q});\nreturn null;', [("cmdi", "confirmed")]),
    "exec không shell": ('Runtime.getRuntime().exec("ping " + q);\nreturn null;', [("cmdi", "undetermined")]),
    "ProcessBuilder tách đối số": ('new ProcessBuilder("ping", "-n", "1", q).start();\nreturn null;', []),
    "đọc file": ('return Files.readString(Paths.get("/data", q));', [("path", "confirmed")]),
    "đọc file có kiểm": ('Path p = BASE.resolve(q).normalize();\nif (!p.startsWith(BASE)) throw new SecurityException();\nreturn Files.readString(p);', [("path", "safe")]),
    "giải tuần tự": ('return new java.io.ObjectInputStream(new java.io.ByteArrayInputStream(Base64.getDecoder().decode(q))).readObject();', [("deser", "confirmed")]),
    "gọi URL": ('return new java.net.URL(q).openStream().readAllBytes();', [("ssrf", "confirmed")]),
    "SpEL": ('return new org.springframework.expression.spel.standard.SpelExpressionParser().parseExpression(q).getValue();', [("eval", "confirmed")]),
}


@pytest.mark.parametrize("name", CASES)
def test_spring(name, audit):
    code, want = CASES[name]
    assert sorted((f.rule, f.verdict) for f in audit({"src/DemoController.java": handler(code)})) == sorted(want)


def test_html_and_types(audit):
    def got(code, **kw):
        return [(f.rule, f.verdict) for f in audit({"src/DemoController.java": handler(code, **kw)})]
    assert got('return "<b>" + q + "</b>";', returns="String") == [("xss", "confirmed")]
    assert got('return "<b>" + HtmlUtils.htmlEscape(q) + "</b>";', returns="String") == [("xss", "safe")]
    assert got('return jdbc.queryForList("SELECT * FROM t WHERE a=" + id);', params="@PathVariable Long id") == [("sqli", "safe")]


def test_controller_service_repository(audit):
    files = {
        "src/a/UserController.java": '''package a;
import org.springframework.web.bind.annotation.*;
import b.UserService;
@RestController
class UserController {
  private final UserService service;
  UserController(UserService service) { this.service = service; }
  @PostMapping("/tim")
  Object find(@RequestBody SearchDto dto) { return service.search(dto.getName(), dto.getAge()); }
}
''',
        "src/a/SearchDto.java": "package a;\nclass SearchDto {\n  private String name;\n  private int age;\n}\n",
        "src/b/UserService.java": "package b;\npublic interface UserService { Object search(String name, int age); }\n",
        "src/b/UserServiceImpl.java": '''package b;
class UserServiceImpl implements UserService {
  private UserRepo repo;
  public Object search(String name, int age) { return repo.byName(name, age); }
}
''',
        "src/b/UserRepo.java": '''package b;
import javax.persistence.EntityManager;
class UserRepo {
  private EntityManager em;
  Object byName(String name, int age) {
    em.createQuery("select u from User u where u.age = " + age);
    return em.createNativeQuery("select * from users where name = '" + name + "'").getResultList();
  }
}
''',
    }
    got = {(f.rel, f.line): f for f in audit(files)}
    bad = got["src/b/UserRepo.java", 7]
    assert bad.verdict == "confirmed" and bad.route.path == "/tim" and "name" in bad.reason
    assert got["src/b/UserRepo.java", 6].verdict == "safe"


ORDER = """package a;
import org.springframework.web.bind.annotation.*;
@RestController
class OrderController {
  private OrderRepo orders;
  @GetMapping("/don/{id}")
  Object one(@PathVariable Long id, java.security.Principal me) {
    Order o = orders.findById(id).orElseThrow();
    %s
    return o;
  }
}
"""
MODEL = {"src/a/Order.java": "package a;\n@Entity\npublic class Order {\n  private Long id;\n  private String customerId;\n}\n",
         "src/a/OrderRepo.java": "package a;\ninterface OrderRepo extends JpaRepository<Order, Long> {}\n"}


@pytest.mark.parametrize("check,want", [("", "confirmed"), ("if (!o.getCustomerId().equals(me.getName())) throw new RuntimeException();", "safe")])
def test_idor(check, want, audit):
    secure = "class Cfg { void c(HttpSecurity h) { h.authorizeHttpRequests(a -> a.requestMatchers(\"/mo/**\").permitAll().anyRequest().authenticated()); } }\n"
    got = audit({**MODEL, "src/a/OrderController.java": ORDER % check, "src/a/Cfg.java": secure})
    assert [(f.rule, f.verdict) for f in got] == [("idor", want)]
    assert got[0].route.auth and got[0].route.path == "/don/{id}"


def test_servlet_and_missing_login(audit):
    got = audit({"A.java": '''import javax.servlet.http.*;
import javax.servlet.annotation.WebServlet;
@WebServlet("/chao")
class A extends HttpServlet {
  protected void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
    response.setContentType("text/html");
    java.io.PrintWriter out = response.getWriter();
    out.println("<p>" + request.getParameter("ten") + "</p>");
  }
}
''', "B.java": '''import org.springframework.web.bind.annotation.*;
@RestController
class B {
  private org.springframework.jdbc.core.JdbcTemplate jdbc;
  @PreAuthorize("hasRole('ADMIN')") @PostMapping("/a") void a(@RequestParam int id) { jdbc.update("DELETE FROM t WHERE id=?", id); }
  @PostMapping("/b") void b(@RequestParam int id) { jdbc.update("DELETE FROM t WHERE id=?", id); }
}
'''})
    assert [(f.rel, f.rule, f.verdict) for f in got] == [("A.java", "xss", "confirmed"), ("B.java", "authn", "confirmed")]
    assert 'request.getParameter("ten")' in got[0].reason and got[1].route.path == "/b"


@pytest.mark.parametrize("on_class, on_method, bad", [
    ("", "", True),
    ("", ', produces = "text/html;charset=UTF-8"', True),
    ("", ", produces = MediaType.TEXT_HTML_VALUE", True),
    ("", ', produces = "application/json"', False),
    (', produces = "application/json"', "", False),
    (', produces = "application/json"', ', produces = "text/html"', True),
])
def test_spring_kieu_noi_dung(audit, on_class, on_method, bad):
    got = audit({"A.java": f'''import org.springframework.web.bind.annotation.*;
@RestController
@RequestMapping(value = "/x"{on_class})
class A {{
  @GetMapping(value = "/chao"{on_method})
  public String chao(@RequestParam String ten) {{ return "<p>" + ten + "</p>"; }}
}}
'''})
    assert [f.rule for f in got] == (["xss"] if bad else [])
