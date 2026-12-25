package dev.nithish.privacyvault.session;

import io.swagger.v3.oas.annotations.tags.Tag;
import dev.nithish.privacyvault.audit.AuditAction;
import dev.nithish.privacyvault.audit.AuditService;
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
@Tag(name = "Sessions", description = "Your active sessions; revoke one or all")
@RestController
@RequestMapping("/api/v1/sessions")
public class SessionController {

    public record SessionView(UUID id, String device, String ipTrunc, Instant createdAt, Instant lastSeenAt,
            boolean current) {
    }

    private final SessionService sessions;
    private final AuditService audit;

    public SessionController(SessionService sessions, AuditService audit) {
        this.sessions = sessions;
        this.audit = audit;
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
        if (!sessions.revoke(me.id(), id)) {
            return ResponseEntity.notFound().build();
        }
        audit.record(AuditAction.SESSION_REVOKED, me.id(), me.id(), "session:" + id);
        return ResponseEntity.noContent().build();
    }

    /** Log out all devices, this one included, in one request. */
    @DeleteMapping
    @PreAuthorize(Roles.ANY_USER)
    ResponseEntity<Void> revokeAll(@AuthenticationPrincipal Jwt jwt) {
        var me = CurrentUser.of(jwt);
        int n = sessions.revokeAll(me.id());
        audit.record(AuditAction.SESSIONS_REVOKED_ALL, me.id(), me.id(), "sessions:" + n);
        return ResponseEntity.noContent().build();
    }
}
