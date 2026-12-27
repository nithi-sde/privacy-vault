package dev.nithish.privacyvault.auth;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.net.URI;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * The browser reaches the API through the web app's origin (Vercel proxy; Vite proxy in dev), so the GitHub
 * callback arrives at Tomcat with the API's own host (privacyvault-api.onrender.com). Spring Security compares
 * the callback URL with the redirect_uri it sent, which is built from PV_API_BASE_URL (the web origin): they
 * would differ and every login would fail.
 *
 * For the callback path only, this presents scheme, host and port from PV_API_BASE_URL. The values come from
 * configuration, never from request headers, so a client cannot influence them (unlike trusting
 * X-Forwarded-Host). The OAuth state check, PKCE and the code exchange are unchanged.
 */
public class OAuthCallbackHostFilter extends OncePerRequestFilter {

    static final String CALLBACK_PREFIX = "/login/oauth2/code/";

    private final String scheme;
    private final String host;
    private final int port;

    public OAuthCallbackHostFilter(String apiBaseUrl) {
        URI base = URI.create(apiBaseUrl);
        if (base.getScheme() == null || base.getHost() == null) {
            throw new IllegalArgumentException("PV_API_BASE_URL must be an absolute URL, e.g. https://example.com");
        }
        this.scheme = base.getScheme();
        this.host = base.getHost();
        this.port = base.getPort() != -1 ? base.getPort() : ("https".equals(scheme) ? 443 : 80);
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return !request.getRequestURI().startsWith(CALLBACK_PREFIX);
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        chain.doFilter(new HttpServletRequestWrapper(request) {
            @Override
            public String getScheme() {
                return scheme;
            }

            @Override
            public String getServerName() {
                return host;
            }

            @Override
            public int getServerPort() {
                return port;
            }

            @Override
            public boolean isSecure() {
                return "https".equals(scheme);
            }

            @Override
            public StringBuffer getRequestURL() {
                boolean defaultPort = ("https".equals(scheme) && port == 443) || ("http".equals(scheme) && port == 80);
                return new StringBuffer(scheme).append("://").append(host)
                        .append(defaultPort ? "" : ":" + port).append(getRequestURI());
            }
        }, response);
    }
}
