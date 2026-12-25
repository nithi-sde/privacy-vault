package dev.nithish.privacyvault.auth;

import java.security.SecureRandom;
import java.time.Duration;
import java.util.Base64;
import org.springframework.http.ResponseCookie;

/**
 * Cookie attributes in one place (security rules 2 and 9).
 *
 * refresh_token: HttpOnly (JS can never read it), Secure, SameSite=Strict, only sent to /api/v1/auth.
 * csrf_token:    readable by the SPA on purpose (double-submit), Secure, SameSite=Strict, sent everywhere on
 *                the origin so document.cookie on any page can read it.
 */
public final class RefreshCookies {

    public static final String REFRESH = "refresh_token";
    public static final String CSRF = "csrf_token";
    public static final String CSRF_HEADER = "X-CSRF-Token";
    public static final String AUTH_PATH = "/api/v1/auth";

    private static final SecureRandom RANDOM = new SecureRandom();

    private RefreshCookies() {
    }

    public static ResponseCookie refresh(String rawToken, Duration maxAge) {
        return ResponseCookie.from(REFRESH, rawToken)
                .httpOnly(true).secure(true).sameSite("Strict").path(AUTH_PATH).maxAge(maxAge).build();
    }

    public static ResponseCookie csrf(String value, Duration maxAge) {
        return ResponseCookie.from(CSRF, value)
                .httpOnly(false).secure(true).sameSite("Strict").path("/").maxAge(maxAge).build();
    }

    public static ResponseCookie clearRefresh() {
        return refresh("", Duration.ZERO);
    }

    public static ResponseCookie clearCsrf() {
        return csrf("", Duration.ZERO);
    }

    /** 256 random bits, base64url. */
    public static String newCsrfToken() {
        byte[] bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
}
