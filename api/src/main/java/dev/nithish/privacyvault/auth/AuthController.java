package dev.nithish.privacyvault.auth;

import io.swagger.v3.oas.annotations.tags.Tag;
import io.swagger.v3.oas.annotations.security.SecurityRequirements;
import dev.nithish.privacyvault.auth.jwt.AccessTokenService;
import dev.nithish.privacyvault.audit.AuditAction;
import dev.nithish.privacyvault.audit.AuditService;
import dev.nithish.privacyvault.common.ClientIp;
import dev.nithish.privacyvault.ratelimit.RateLimitExceededException;
import dev.nithish.privacyvault.ratelimit.RateLimitKeys;
import dev.nithish.privacyvault.ratelimit.RateLimitPolicy;
import dev.nithish.privacyvault.ratelimit.RateLimiter;
import dev.nithish.privacyvault.session.SessionService;
import jakarta.servlet.http.HttpServletRequest;
import java.time.Clock;
import java.time.Duration;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.CookieValue;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** FR-1.4 / FR-1.5. The refresh cookie is the credential here; CsrfDoubleSubmitFilter guards this path. */
@Tag(name = "Auth", description = "Refresh-token rotation, logout and step-up re-login (refresh cookie + CSRF header)")
@RestController
@RequestMapping("/api/v1/auth")
public class AuthController {

    /** The access token is kept in memory by the SPA, never in storage or a cookie. */
    public record TokenResponse(String accessToken, String tokenType, long expiresIn) {
    }

    private final RefreshTokenService refreshTokens;
    private final AccessTokenService accessTokens;
    private final SessionService sessions;
    private final RateLimiter rateLimiter;
    private final RateLimitPolicy rateLimits;
    private final Clock clock;
    private final String webOrigin;
    private final AuditService audit;

    public AuthController(RefreshTokenService refreshTokens, AccessTokenService accessTokens,
            SessionService sessions, RateLimiter rateLimiter, RateLimitPolicy rateLimits, Clock clock,
            @Value("${PV_WEB_ORIGIN:http://localhost:5173}") String webOrigin, AuditService audit) {
        this.audit = audit;
        this.webOrigin = webOrigin;
        this.refreshTokens = refreshTokens;
        this.accessTokens = accessTokens;
        this.sessions = sessions;
        this.rateLimiter = rateLimiter;
        this.rateLimits = rateLimits;
        this.clock = clock;
    }

    /** Public by design: the caller has no valid access token yet, that is why it is refreshing. */
    @SecurityRequirements // authenticated by the HttpOnly refresh cookie, not a bearer token
    @PostMapping("/refresh")
    @PreAuthorize("permitAll()")
    ResponseEntity<TokenResponse> refresh(
            @CookieValue(name = RefreshCookies.REFRESH, required = false) String refreshToken,
            HttpServletRequest request) {
        // FR-3.2: 20/min per session. Unknown tokens are limited per IP instead (they fail anyway).
        String key = refreshTokens.sessionOf(refreshToken).map(sid -> "session:" + sid)
                .orElseGet(() -> RateLimitKeys.ip(ClientIp.full(request)));
        var decision = rateLimiter.tryConsume(rateLimits.refresh(), key);
        if (!decision.allowed()) {
            throw new RateLimitExceededException(decision.retryAfterSeconds());
        }
        var next = refreshTokens.rotate(refreshToken); // throws InvalidRefreshTokenException -> generic 401
        var access = accessTokens.issue(next.userId(), next.role(), next.sessionId());
        Duration remaining = Duration.between(clock.instant(), next.expiresAt());
        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .header(HttpHeaders.SET_COOKIE, RefreshCookies.refresh(next.rawToken(), remaining).toString())
                .header(HttpHeaders.SET_COOKIE, RefreshCookies.csrf(RefreshCookies.newCsrfToken(), remaining).toString())
                .body(new TokenResponse(access.token(), "Bearer", access.expiresInSeconds()));
    }

    /**
     * FR-6.3 step-up, part 1. A browser navigation (not XHR): the refresh cookie (path /api/v1/auth) identifies
     * the session that wants to step up; it is remembered in the short-lived OAuth login session and the browser
     * is sent through GitHub again. Part 2 is in LoginSuccessHandler. Nothing changes if the cookie is invalid.
     */
    @SecurityRequirements // authenticated by the HttpOnly refresh cookie, not a bearer token
    @GetMapping("/step-up")
    @PreAuthorize("permitAll()")
    ResponseEntity<Void> stepUp(@CookieValue(name = RefreshCookies.REFRESH, required = false) String refreshToken,
            HttpServletRequest request) {
        var owner = refreshTokens.peekActive(refreshToken);
        if (owner.isEmpty()) {
            return redirect(webOrigin + "/?error=stepup_failed");
        }
        var httpSession = request.getSession(true);
        httpSession.setAttribute(LoginSuccessHandler.STEP_UP_SESSION, owner.get().sessionId().toString());
        httpSession.setAttribute(LoginSuccessHandler.STEP_UP_USER, owner.get().userId().toString());
        return redirect("/oauth2/authorization/github");
    }

    private static ResponseEntity<Void> redirect(String location) {
        return ResponseEntity.status(302).header(HttpHeaders.LOCATION, location)
                .cacheControl(CacheControl.noStore()).build();
    }

    /**
     * Day 6. Cookie-authenticated like /refresh (so CSRF-guarded), and always succeeds: whatever the state of the
     * token, the browser ends up without cookies and the token family is dead.
     */
    @SecurityRequirements // authenticated by the HttpOnly refresh cookie, not a bearer token
    @PostMapping("/logout")
    @PreAuthorize("permitAll()")
    ResponseEntity<Void> logout(
            @CookieValue(name = RefreshCookies.REFRESH, required = false) String refreshToken) {
        refreshTokens.revoke(refreshToken).ifPresent(r -> {
            sessions.end(r.sessionId(), r.userId());
            audit.record(AuditAction.LOGOUT, r.userId(), r.userId(), "session:" + r.sessionId());
        });
        return ResponseEntity.noContent()
                .cacheControl(CacheControl.noStore())
                .header(HttpHeaders.SET_COOKIE, RefreshCookies.clearRefresh().toString())
                .header(HttpHeaders.SET_COOKIE, RefreshCookies.clearCsrf().toString())
                .build();
    }
}
