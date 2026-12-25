package dev.nithish.privacyvault.auth;

import dev.nithish.privacyvault.auth.jwt.AccessTokenService;
import java.time.Clock;
import java.time.Duration;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.CookieValue;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** FR-1.4 / FR-1.5. The refresh cookie is the credential here; CsrfDoubleSubmitFilter guards this path. */
@RestController
@RequestMapping("/api/v1/auth")
public class AuthController {

    /** The access token is kept in memory by the SPA, never in storage or a cookie. */
    public record TokenResponse(String accessToken, String tokenType, long expiresIn) {
    }

    private final RefreshTokenService refreshTokens;
    private final AccessTokenService accessTokens;
    private final Clock clock;

    public AuthController(RefreshTokenService refreshTokens, AccessTokenService accessTokens, Clock clock) {
        this.refreshTokens = refreshTokens;
        this.accessTokens = accessTokens;
        this.clock = clock;
    }

    /** Public by design: the caller has no valid access token yet, that is why it is refreshing. */
    @PostMapping("/refresh")
    @PreAuthorize("permitAll()")
    ResponseEntity<TokenResponse> refresh(
            @CookieValue(name = RefreshCookies.REFRESH, required = false) String refreshToken) {
        var next = refreshTokens.rotate(refreshToken); // throws InvalidRefreshTokenException -> generic 401
        var access = accessTokens.issue(next.userId(), next.role(), next.sessionId());
        Duration remaining = Duration.between(clock.instant(), next.expiresAt());
        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .header(HttpHeaders.SET_COOKIE, RefreshCookies.refresh(next.rawToken(), remaining).toString())
                .header(HttpHeaders.SET_COOKIE, RefreshCookies.csrf(RefreshCookies.newCsrfToken(), remaining).toString())
                .body(new TokenResponse(access.token(), "Bearer", access.expiresInSeconds()));
    }
}
