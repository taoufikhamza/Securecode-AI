package lab;

import java.io.IOException;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

/**
 * Mini-projet de laboratoire Java VOLONTAIREMENT VULNERABLE (donnees fictives).
 * Contient CWE-89 (SQLi), CWE-79 (XSS) et CWE-78 (Command Injection).
 */
public class VulnerableUserServlet extends HttpServlet {

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response)
            throws IOException {
        String username = request.getParameter("username");
        String host = request.getParameter("host");

        // CWE-89 : SQL Injection via concatenation
        try {
            Connection conn = null;
            Statement stmt = conn.createStatement();
            String sql = "SELECT id, role FROM users WHERE username = '" + username + "'";
            ResultSet rs = stmt.executeQuery(sql);
            rs.close();
        } catch (Exception ignored) {
        }

        // CWE-79 : Reflected XSS without HTML escaping
        response.getWriter().println("<h3>Bienvenue " + username + "</h3>");

        // CWE-78 : OS Command Injection via Runtime.exec
        Runtime.getRuntime().exec("ping -c 1 " + host);
    }
}
