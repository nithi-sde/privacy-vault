package dev.nithish.privacyvault.session;

import dev.nithish.privacyvault.common.CurrentUser;
import dev.nithish.privacyvault.common.Roles;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** FR-2.3. Always scoped to the caller's own sessions (user id from the token, never from the request). */
@RestController
@RequestMapping("/api/v1/sessions")
public class SessionController {

    public record SessionView(UUID id, String device, String ipTrunc, Instant createdAt, Instant lastSeenAt,
            boolean current) {
    }

    private final SessionService sessions;

    public SessionController(SessionService sessions) {
        this.sessions = sessions;
    }

    @GetMapping
    @PreAuthorize(Roles.ANY_USER)
    List<SessionView> list(@AuthenticationPrincipal Jwt jwt) {
        var me = CurrentUser.of(jwt);
        return sessions.list(me.id()).stream()
                .map(s -> new SessionView(s.id(), s.device(), s.ipTrunc(), s.createdAt(), s.lastSeenAt(),
                        s.id().equals(me.sessionId())))
                .toList();
    }

    @DeleteMapping("/{id}")
    @PreAuthorize(Roles.ANY_USER)
    ResponseEntity<Void> revoke(@AuthenticationPrincipal Jwt jwt, @PathVariable UUID id) {
        var me = CurrentUser.of(jwt);
        return sessions.revoke(me.id(), id) ? ResponseEntity.noContent().build() : ResponseEntity.notFound().build();
    }

    /** Log out all devices, this one included, in one request. */
    @DeleteMapping
    @PreAuthorize(Roles.ANY_USER)
    ResponseEntity<Void> revokeAll(@AuthenticationPrincipal Jwt jwt) {
        sessions.revokeAll(CurrentUser.of(jwt).id());
        return ResponseEntity.noContent().build();
    }
}
