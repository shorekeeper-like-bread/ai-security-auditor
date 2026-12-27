package shop;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.sql.*;
import java.util.*;
import javax.servlet.http.*;

public class Shop extends HttpServlet {
    static Connection conn;

    static String text(ResultSet rs) throws SQLException {
        StringBuilder out = new StringBuilder();
        while (rs.next()) {
            out.append(rs.getString(1)).append(';');
        }
        return out.toString();
    }

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        resp.setContentType("text/plain;charset=UTF-8");
        String kind = req.getParameter("kind");
        try {
            String out;
            if ("name".equals(kind)) {
                out = byName(req);
            } else if ("like".equals(kind)) {
                out = like(req);
            } else if ("id".equals(kind)) {
                out = byId(req);
            } else if ("two".equals(kind)) {
                out = two(req);
            } else if ("add".equals(kind)) {
                out = add(req);
            } else if ("echo".equals(kind)) {
                out = echo(req);
            } else {
                out = page(req);
            }
            resp.getWriter().write(out);
        } catch (SQLException e) {
            resp.sendError(500);
        } catch (NoSuchFileException e) {
            resp.sendError(404);
        }
    }

    String byName(HttpServletRequest req) throws SQLException {
        String q = req.getParameter("q");
        Statement st = conn.createStatement();
        ResultSet rs = st.executeQuery("SELECT name FROM item WHERE name = '" + q + "'");
        return text(rs);
    }

    String like(HttpServletRequest req) throws SQLException {
        String q = req.getParameter("q");
        String sql = "SELECT name FROM item WHERE name LIKE '%" + q + "%' ORDER BY id";
        try (Statement st = conn.createStatement()) {
            ResultSet rs = st.executeQuery(sql);
            return text(rs);
        }
    }

    String byId(HttpServletRequest req) throws SQLException {
        String id = req.getParameter("q");
        PreparedStatement st = conn.prepareStatement("SELECT name FROM item WHERE id = " + id);
        ResultSet rs = st.executeQuery();
        return text(rs);
    }

    String two(HttpServletRequest req) throws SQLException {
        String q = req.getParameter("q");
        String price = req.getParameter("price");
        PreparedStatement st = conn.prepareStatement("SELECT name FROM item WHERE price >= ? AND name <> '" + q + "' ORDER BY id");
        st.setInt(1, Integer.parseInt(price));
        ResultSet rs = st.executeQuery();
        return text(rs);
    }

    String add(HttpServletRequest req) throws SQLException {
        String q = req.getParameter("q");
        Statement st = conn.createStatement();
        int n = st.executeUpdate("INSERT INTO item (name, price) VALUES ('" + q + "', 5)");
        return "" + n;
    }

    String echo(HttpServletRequest req) throws IOException {
        String q = req.getParameter("q");
        Process p = Runtime.getRuntime().exec(new String[]{"cmd.exe", "/c", "hostname " + q});
        return p == null ? "" : "ok";
    }

    String page(HttpServletRequest req) throws IOException {
        String q = req.getParameter("q");
        return new String(Files.readAllBytes(Paths.get("trang", q)), StandardCharsets.UTF_8);
    }
}
