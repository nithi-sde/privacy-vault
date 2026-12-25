package dev.nithish.privacyvault.dsar;

import dev.nithish.privacyvault.common.CurrentUser;
import dev.nithish.privacyvault.common.Roles;
import dev.nithish.privacyvault.session.SessionCheckFilter;
import dev.nithish.privacyvault.session.SessionInfo;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotNull;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/** FR-6.1 - 6.3 for the data subject. Only ever the caller's own requests. */
@RestController
@RequestMapping("/api/v1/dsar")
public class DsarController {

    public record CreateRequest(@NotNull DsarType type) {
    }

    /** What the data subject sees. The rejection reason is included (FR-6.6). */
    public record DsarView(UUID id, DsarType type, DsarStatus status, Instant receivedAt, Instant dueAt,
            Instant verifiedAt, Instant completedAt, Instant executeAfter, String reason) {
        static DsarView of(DsarRequest r) {
            return new DsarView(r.getId(), r.getType(), r.getStatus(), r.getReceivedAt(), r.getDueAt(),
                    r.getVerifiedAt(), r.getCompletedAt(), r.getExecuteAfter(), r.getReason());
        }
    }

    private final DsarService dsar;

    public DsarController(DsarService dsar) {
        this.dsar = dsar;
    }

    /** Requires a GitHub re-login in the last 5 minutes (403 step-up-required otherwise); 3 per day. */
    @PostMapping
    @PreAuthorize(Roles.ANY_USER)
    @ResponseStatus(HttpStatus.CREATED)
    DsarView create(@AuthenticationPrincipal Jwt jwt, @Valid @RequestBody CreateRequest body,
            HttpServletRequest request) {
        var session = (SessionInfo) request.getAttribute(SessionCheckFilter.CURRENT_SESSION);
        return DsarView.of(dsar.create(CurrentUser.of(jwt).id(), session, body.type()));
    }

    @GetMapping
    @PreAuthorize(Roles.ANY_USER)
    List<DsarView> mine(@AuthenticationPrincipal Jwt jwt) {
        return dsar.mine(CurrentUser.of(jwt).id()).stream().map(DsarView::of).toList();
    }

    @GetMapping("/{id}")
    @PreAuthorize(Roles.ANY_USER)
    DsarView one(@AuthenticationPrincipal Jwt jwt, @PathVariable UUID id) {
        return DsarView.of(dsar.mine(CurrentUser.of(jwt).id(), id));
    }

    @PostMapping("/{id}/cancel")
    @PreAuthorize(Roles.ANY_USER)
    DsarView cancel(@AuthenticationPrincipal Jwt jwt, @PathVariable UUID id) {
        return DsarView.of(dsar.cancel(CurrentUser.of(jwt).id(), id));
    }
}
