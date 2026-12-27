package shop;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/shop")
public class ItemController {
    private static final String TEXT = "text/plain;charset=UTF-8";
    private final JdbcTemplate jdbc;

    public ItemController(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    static String text(List<String> rows) {
        StringBuilder out = new StringBuilder();
        for (String row : rows) {
            out.append(row).append(';');
        }
        return out.toString();
    }

    @GetMapping(value = "/name", produces = TEXT)
    public String byName(@RequestParam String q) {
        return text(jdbc.queryForList("SELECT name FROM item WHERE name = '" + q + "'", String.class));
    }

    @GetMapping(value = "/like", produces = TEXT)
    public String like(@RequestParam String q) {
        String sql = "SELECT name FROM item WHERE name LIKE '%" + q + "%' ORDER BY id";
        List<String> rows = jdbc.query(sql, (rs, i) -> rs.getString("name"));
        return text(rows);
    }

    @GetMapping(value = "/id", produces = TEXT)
    public String byId(@RequestParam("q") String id) {
        StringBuilder out = new StringBuilder();
        for (Map<String, Object> row : jdbc.queryForList("SELECT name FROM item WHERE id = " + id)) {
            out.append(row.get("name")).append(';');
        }
        return out.toString();
    }

    @GetMapping(value = "/two", produces = TEXT)
    public String two(@RequestParam String q, @RequestParam String price) {
        return text(jdbc.queryForList("SELECT name FROM item WHERE price >= " + price + " AND name <> '" + q + "' ORDER BY id", String.class));
    }

    @GetMapping(value = "/add", produces = TEXT)
    public String add(@RequestParam String q) {
        int n = jdbc.update("INSERT INTO item (name, price) VALUES ('" + q + "', 5)");
        return "" + n;
    }

    @GetMapping(value = "/page", produces = TEXT)
    public String page(@RequestParam String q) throws IOException {
        return new String(Files.readAllBytes(Paths.get("trang", q)), StandardCharsets.UTF_8);
    }

    @GetMapping(value = "/hello", produces = "text/html;charset=UTF-8")
    public String hello(@RequestParam String q) {
        return "<p>Chào " + q + "</p>";
    }

    @ExceptionHandler(NoSuchFileException.class)
    @ResponseStatus(org.springframework.http.HttpStatus.NOT_FOUND)
    public String missing() {
        return "";
    }
}
