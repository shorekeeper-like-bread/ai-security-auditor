package shop;

import java.io.File;
import java.sql.*;
import org.apache.catalina.Context;
import org.apache.catalina.startup.Tomcat;

public class Main {
    public static void main(String[] args) throws Exception {
        Shop.conn = DriverManager.getConnection("jdbc:sqlite::memory:");
        try (Statement st = Shop.conn.createStatement()) {
            st.executeUpdate("CREATE TABLE item (id INTEGER PRIMARY KEY, name TEXT, price INTEGER)");
            st.executeUpdate("INSERT INTO item (name, price) VALUES ('an', 1), ('o''neil', 2), ('Bánh mì', 3)");
        }
        Tomcat tomcat = new Tomcat();
        tomcat.setBaseDir(new File("tomcat").getAbsolutePath());
        tomcat.setPort(0);
        Context ctx = tomcat.addContext("", new File(".").getAbsolutePath());
        Tomcat.addServlet(ctx, "shop", new Shop());
        ctx.addServletMappingDecoded("/shop", "shop");
        tomcat.getConnector();
        tomcat.start();
        System.out.println("PORT " + tomcat.getConnector().getLocalPort());
        System.out.flush();
        System.in.read();
        System.exit(0);
    }
}
