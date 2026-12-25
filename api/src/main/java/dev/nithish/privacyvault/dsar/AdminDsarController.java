package dev.nithish.privacyvault.dsar;

import io.swagger.v3.oas.annotations.tags.Tag;
import dev.nithish.privacyvault.common.CurrentUser;
import dev.nithish.privacyvault.common.Roles;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/** FR-9.2 admin queue (by due date, with deadline flags) and actions. */
@Tag(name = "Admin: requests", description = "Request queue by due date, deadline flags, actions (FR-7.1, FR-9.2)")
@RestController
@RequestMapping("/api/v1/admin/dsar")
public class AdminDsarController {

    public record AdminDsarView(UUID id, UUID userId, DsarType type, DsarStatus status, Instant receivedAt,
            Instant dueAt, long daysLeft, DeadlineFlag deadline, Instant verifiedAt, Instant completedAt,
            Instant executeAfter, String reason) {
        static AdminDsarView of(DsarRequest r, Instant now) {
            return new AdminDsarView(r.getId(), r.getUserId(), r.getType(), r.getStatus(), r.getReceivedAt(),
                    r.getDueAt(), Duration.between(now, r.getDueAt()).toDays(), DeadlineFlag.of(r, now),
                    r.getVerifiedAt(), r.getCompletedAt(), r.getExecuteAfter(), r.getReason());
        }
    }

    /** No personal data in the reason: it is stored unencrypted and outlives an erasure. */
    public record RejectRequest(@NotBlank @Size(max = 500) String reason) {
    }

    private final DsarService dsar;
    private final DeadlineService deadlines;

    public AdminDsarController(DsarService dsar, DeadlineService deadlines) {
        this.dsar = dsar;
        this.deadlines = deadlines;
    }

    /** FR-7.1: counts for the dashboard badges (open requests with 7 days or less left, and overdue ones). */
    @GetMapping("/deadlines")
    @PreAuthorize(Roles.ADMIN)
    DeadlineService.Summary deadlines() {
        return deadlines.summary();
    }

    @GetMapping
    @PreAuthorize(Roles.ADMIN)
    List<AdminDsarView> queue(@RequestParam(defaultValue = "false") boolean includeClosed) {
        Instant now = dsar.now();
        return dsar.queue(includeClosed).stream().map(r -> AdminDsarView.of(r, now)).toList();
    }

    @GetMapping("/{id}")
    @PreAuthorize(Roles.ADMIN)
    AdminDsarView one(@AuthenticationPrincipal Jwt jwt, @PathVariable UUID id) {
        return AdminDsarView.of(dsar.getAsAdmin(CurrentUser.of(jwt).id(), id), dsar.now());
    }

    @PostMapping("/{id}/start")
    @PreAuthorize(Roles.ADMIN)
    AdminDsarView start(@AuthenticationPrincipal Jwt jwt, @PathVariable UUID id) {
        return AdminDsarView.of(dsar.start(CurrentUser.of(jwt).id(), id), dsar.now());
    }

    @PostMapping("/{id}/reject")
    @PreAuthorize(Roles.ADMIN)
    AdminDsarView reject(@AuthenticationPrincipal Jwt jwt, @PathVariable UUID id,
            @Valid @RequestBody RejectRequest body) {
        return AdminDsarView.of(dsar.reject(CurrentUser.of(jwt).id(), id, body.reason().trim()), dsar.now());
    }
}
