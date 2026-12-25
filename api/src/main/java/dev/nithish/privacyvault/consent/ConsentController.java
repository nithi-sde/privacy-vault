package dev.nithish.privacyvault.consent;

import io.swagger.v3.oas.annotations.tags.Tag;
import dev.nithish.privacyvault.audit.AuditAction;
import dev.nithish.privacyvault.audit.AuditService;
import dev.nithish.privacyvault.common.CurrentUser;
import dev.nithish.privacyvault.common.Roles;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import java.util.List;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/** FR-4.1, 4.2, 4.5 for the signed-in user. The user id always comes from the token. */
@Tag(name = "Consents", description = "Grant and withdraw consent per purpose; full history (FR-4)")
@RestController
@Validated
@RequestMapping("/api/v1")
public class ConsentController {

    public record PurposeView(String code, String description, String policyVersion) {
    }

    /** granted=true grants, granted=false withdraws: one call either way. */
    public record ConsentChange(@NotNull Boolean granted) {
    }

    private final ConsentService consents;
    private final AuditService audit;

    public ConsentController(ConsentService consents, AuditService audit) {
        this.consents = consents;
        this.audit = audit;
    }

    @GetMapping("/consent-purposes")
    @PreAuthorize(Roles.ANY_USER)
    List<PurposeView> purposes() {
        return consents.activePurposes().stream()
                .map(p -> new PurposeView(p.getCode(), p.getDescription(), p.getPolicyVersion())).toList();
    }

    @GetMapping("/consents")
    @PreAuthorize(Roles.ANY_USER)
    List<ConsentService.ConsentState> current(@AuthenticationPrincipal Jwt jwt) {
        return consents.currentState(CurrentUser.of(jwt).id());
    }

    @PostMapping("/consents/{purpose}")
    @PreAuthorize(Roles.ANY_USER)
    @ResponseStatus(HttpStatus.CREATED)
    ConsentService.HistoryEntry change(@AuthenticationPrincipal Jwt jwt,
            @PathVariable @Pattern(regexp = "[a-z_]{1,64}") String purpose,
            @Valid @RequestBody ConsentChange body) {
        var me = CurrentUser.of(jwt);
        var r = consents.record(me.id(), purpose, body.granted(), ConsentSource.WEB);
        return new ConsentService.HistoryEntry(r.getId(), purpose, r.getPolicyVersion(), r.isGranted(), r.getSource(),
                r.getCreatedAt());
    }

    @GetMapping("/consents/history")
    @PreAuthorize(Roles.ANY_USER)
    List<ConsentService.HistoryEntry> history(@AuthenticationPrincipal Jwt jwt) {
        return consents.history(CurrentUser.of(jwt).id());
    }

    /** FR-4.5 for admins (e.g. to answer "prove this user consented"). Audited as admin data access (Day 18). */
    @GetMapping("/admin/users/{userId}/consents/history")
    @PreAuthorize(Roles.ADMIN)
    List<ConsentService.HistoryEntry> historyForAdmin(@AuthenticationPrincipal Jwt jwt, @PathVariable UUID userId) {
        audit.record(AuditAction.ADMIN_DATA_ACCESS, CurrentUser.of(jwt).id(), userId, "consent-history");
        return consents.history(userId);
    }
}
