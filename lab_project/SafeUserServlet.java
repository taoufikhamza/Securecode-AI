package lab;

import java.io.IOException;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import org.owasp.esapi.ESAPI;

/**
 * Version CORRIGEE (safe) du mini-projet de laboratoire Java.
 * Mitige CWE-89 (PreparedStatement), CWE-79 (ESAPI encodeForHTML) et CWE-78 (allowlist + ProcessBuilder).
 */
public class SafeUserServlet extends HttpServlet {

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response)
            throws IOException {
        String username = request.getParameter("username");
        String host = request.getParameter("host");

        // CWE-89 mitigated: PreparedStatement with '?' placeholder
        try {
            Connection conn = null;
            String sql = "SELECT id, role FROM users WHERE username = ?";
            PreparedStatement stmt = conn.prepareStatement(sql);
            stmt.setString(1, username);
            ResultSet rs = stmt.executeQuery();
            rs.close();
        } catch (Exception ignored) {
        }

        // CWE-79 mitigated: HTML encoding
        response.getWriter().println("<h3>Bienvenue " + ESAPI.encoder().encodeForHTML(username) + "</h3>");

        // CWE-78 mitigated: strict allowlist + ProcessBuilder list (no shell)
        if (host != null && host.matches("^[a-zA-Z0-9.-]+$")) {
            new ProcessBuilder("ping", "-c", "1", host).start();
        }
    }
}
