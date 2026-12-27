package shop;

import java.io.File;
import org.apache.catalina.Context;
import org.apache.catalina.startup.Tomcat;
import org.springframework.context.annotation.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.SingleConnectionDataSource;
import org.springframework.web.context.support.AnnotationConfigWebApplicationContext;
import org.springframework.web.servlet.DispatcherServlet;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;

@Configuration
@EnableWebMvc
@Import(ItemController.class)
public class SpringMain {
    @Bean
    public JdbcTemplate jdbc() {
        JdbcTemplate jdbc = new JdbcTemplate(new SingleConnectionDataSource("jdbc:sqlite::memory:", true));
        jdbc.execute("CREATE TABLE item (id INTEGER PRIMARY KEY, name TEXT, price INTEGER)");
        jdbc.execute("INSERT INTO item (name, price) VALUES ('an', 1), ('o''neil', 2), ('Bánh mì', 3)");
        return jdbc;
    }

    public static void main(String[] args) throws Exception {
        Tomcat tomcat = new Tomcat();
        tomcat.setBaseDir(new File("tomcat").getAbsolutePath());
        tomcat.setPort(0);
        Context ctx = tomcat.addContext("", new File(".").getAbsolutePath());
        AnnotationConfigWebApplicationContext spring = new AnnotationConfigWebApplicationContext();
        spring.register(SpringMain.class);
        Tomcat.addServlet(ctx, "shop", new DispatcherServlet(spring)).setLoadOnStartup(1);
        ctx.addServletMappingDecoded("/", "shop");
        tomcat.getConnector();
        tomcat.start();
        System.out.println("PORT " + tomcat.getConnector().getLocalPort());
        System.out.flush();
        System.in.read();
        System.exit(0);
    }
}
