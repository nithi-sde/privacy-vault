package dev.nithish.privacyvault.ratelimit;

import dev.nithish.privacyvault.common.ClientIp;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * FR-3.1 / 3.2 / 3.3. Runs before Spring Security (security rule 4), so floods are rejected before any token
 * parsing, database or Redis-session work happens.
 *   every route except health:  100/min per client IP
 *   /oauth2/authorization/**:   10/min per client IP (each login starts here)
 * Over the limit: 429, Retry-After header, ProblemDetail body, and a log line with the truncated IP only.
 */
public class RateLimitFilter extends OncePerRequestFilter {

    private static final Logger log = LoggerFactory.getLogger(RateLimitFilter.class);

    private final RateLimiter limiter;
    private final RateLimitPolicy policy;

    public RateLimitFilter(RateLimiter limiter, RateLimitPolicy policy) {
        this.limiter = limiter;
        this.policy = policy;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return "/actuator/health".equals(request.getRequestURI()); // platform health checks
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String ipKey = RateLimitKeys.ip(ClientIp.full(request));

        var decision = limiter.tryConsume(policy.global(), ipKey);
        if (decision.allowed() && request.getRequestURI().startsWith("/oauth2/authorization/")) {
            decision = limiter.tryConsume(policy.login(), ipKey);
            if (!decision.allowed()) {
                reject(request, response, policy.login().scope(), decision.retryAfterSeconds());
                return;
            }
        } else if (!decision.allowed()) {
            reject(request, response, policy.global().scope(), decision.retryAfterSeconds());
            return;
        }
        chain.doFilter(request, response);
    }

    static void reject(HttpServletRequest request, HttpServletResponse response, String scope, long retryAfter)
            throws IOException {
        log.warn("security_event=rate_limited scope={} ip_trunc={} method={}", scope, ClientIp.truncated(request),
                request.getMethod());
        response.setStatus(429);
        response.setHeader("Retry-After", Long.toString(retryAfter));
        response.setContentType("application/problem+json");
        response.getOutputStream().write(("{\"type\":\"about:blank\",\"title\":\"Too Many Requests\",\"status\":429,"
                + "\"detail\":\"Too many requests. Retry after " + retryAfter + " seconds.\"}")
                .getBytes(StandardCharsets.UTF_8));
    }
}
