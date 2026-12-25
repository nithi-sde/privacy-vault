package dev.nithish.privacyvault.auth;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Set;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Double-submit CSRF protection (security rule 9) for the endpoints that rely on a cookie the browser
 * attaches by itself: the csrf_token cookie must equal the X-CSRF-Token header. A cross-site page can make
 * the browser send the cookie but cannot read it, so it cannot set the matching header.
 *
 * Bearer-token endpoints do not need this: the token is not attached automatically.
 */
public class CsrfDoubleSubmitFilter extends OncePerRequestFilter {

    private static final Set<String> SAFE_METHODS = Set.of("GET", "HEAD", "OPTIONS", "TRACE");
    private static final byte[] DENIED = ("{\"type\":\"about:blank\",\"title\":\"Forbidden\",\"status\":403,"
            + "\"detail\":\"CSRF token missing or invalid.\"}").getBytes(StandardCharsets.UTF_8);

    private final Set<String> protectedPaths;

    public CsrfDoubleSubmitFilter(Set<String> protectedPaths) {
        this.protectedPaths = protectedPaths;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return SAFE_METHODS.contains(request.getMethod()) || !protectedPaths.contains(request.getRequestURI());
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String header = request.getHeader(RefreshCookies.CSRF_HEADER);
        String cookie = cookieValue(request);
        if (header == null || cookie == null || header.isEmpty()
                || !MessageDigest.isEqual(header.getBytes(StandardCharsets.UTF_8),
                        cookie.getBytes(StandardCharsets.UTF_8))) { // constant-time compare
            response.setStatus(HttpServletResponse.SC_FORBIDDEN);
            response.setContentType("application/problem+json");
            response.getOutputStream().write(DENIED);
            return;
        }
        chain.doFilter(request, response);
    }

    private static String cookieValue(HttpServletRequest request) {
        if (request.getCookies() == null) {
            return null;
        }
        for (Cookie c : request.getCookies()) {
            if (RefreshCookies.CSRF.equals(c.getName())) {
                return c.getValue();
            }
        }
        return null;
    }
}
