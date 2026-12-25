package dev.nithish.privacyvault.session;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataAccessException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * FR-2.2. Runs right after the bearer token was verified: a cryptographically valid token whose session was
 * logged out, revoked or timed out is rejected with 401. Redis unavailable means 503, never "let it through".
 */
public class SessionCheckFilter extends OncePerRequestFilter {

    /** Request attribute holding the validated {@link SessionInfo}, for controllers that need the current session. */
    public static final String CURRENT_SESSION = SessionCheckFilter.class.getName() + ".session";

    private static final Logger log = LoggerFactory.getLogger(SessionCheckFilter.class);
    private static final byte[] UNAUTHORIZED = ("{\"type\":\"about:blank\",\"title\":\"Unauthorized\",\"status\":401,"
            + "\"detail\":\"Authentication is required.\"}").getBytes(StandardCharsets.UTF_8);
    private static final byte[] UNAVAILABLE = ("{\"type\":\"about:blank\",\"title\":\"Service Unavailable\","
            + "\"status\":503,\"detail\":\"Please try again shortly.\"}").getBytes(StandardCharsets.UTF_8);

    private final SessionService sessions;

    public SessionCheckFilter(SessionService sessions) {
        this.sessions = sessions;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        if (SecurityContextHolder.getContext().getAuthentication() instanceof JwtAuthenticationToken auth) {
            try {
                UUID sid = UUID.fromString(auth.getToken().getClaimAsString("sid"));
                UUID sub = UUID.fromString(auth.getToken().getSubject());
                var session = sessions.validate(sid, sub);
                if (session.isEmpty()) {
                    reject(response, HttpServletResponse.SC_UNAUTHORIZED, UNAUTHORIZED);
                    return;
                }
                request.setAttribute(CURRENT_SESSION, session.get());
            } catch (DataAccessException e) {
                log.error("Session store unavailable", e);
                reject(response, HttpServletResponse.SC_SERVICE_UNAVAILABLE, UNAVAILABLE);
                return;
            }
        }
        chain.doFilter(request, response);
    }

    private static void reject(HttpServletResponse response, int status, byte[] body) throws IOException {
        SecurityContextHolder.clearContext();
        response.setStatus(status);
        response.setContentType("application/problem+json");
        response.getOutputStream().write(body);
    }
}
