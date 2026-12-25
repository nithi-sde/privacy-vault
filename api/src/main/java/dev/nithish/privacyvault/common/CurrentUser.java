package dev.nithish.privacyvault.common;

import java.util.UUID;
import org.springframework.security.oauth2.jwt.Jwt;

/** The caller as proven by the verified access token. Every user-scoped query takes its id from here, never from input. */
public record CurrentUser(UUID id, UUID sessionId, String role) {

    public static CurrentUser of(Jwt jwt) {
        return new CurrentUser(UUID.fromString(jwt.getSubject()), UUID.fromString(jwt.getClaimAsString("sid")),
                jwt.getClaimAsString("role"));
    }

    public boolean isAdmin() {
        return "PRIVACY_ADMIN".equals(role) || "SUPER_ADMIN".equals(role);
    }
}
