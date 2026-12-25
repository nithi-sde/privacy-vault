package dev.nithish.privacyvault.auth;

import io.swagger.v3.oas.annotations.tags.Tag;
import dev.nithish.privacyvault.audit.AuditAction;
import dev.nithish.privacyvault.audit.AuditService;
import dev.nithish.privacyvault.common.CurrentUser;
import dev.nithish.privacyvault.common.Roles;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import dev.nithish.privacyvault.crypto.EmailHmac;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.time.Instant;
import java.util.UUID;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * FR-5.3: an admin finds a data subject by email (e.g. a request that arrived by mail) without the database ever
 * holding plaintext emails. POST, so the email travels in the body and not in a URL that ends up in access logs.
 */
@Tag(name = "Admin: users", description = "Role management and user lookup for admins")
@RestController
@RequestMapping("/api/v1/admin/users")
public class AdminUserController {

    public record LookupRequest(@NotBlank @Email @Size(max = 320) String email) {
        @Override
        public String toString() {
            return "LookupRequest[***]";
        }
    }

    public record UserSummary(UUID id, String role, String status, Instant createdAt) {
    }

    private final UserRepository users;
    private final EmailHmac emailHmac;
    private final AuditService audit;

    public AdminUserController(UserRepository users, EmailHmac emailHmac, AuditService audit) {
        this.users = users;
        this.emailHmac = emailHmac;
        this.audit = audit;
    }

    @PostMapping("/lookup")
    @PreAuthorize(Roles.ADMIN)
    ResponseEntity<UserSummary> lookup(@AuthenticationPrincipal Jwt jwt, @Valid @RequestBody LookupRequest body) {
        UUID adminId = CurrentUser.of(jwt).id();
        return users.findByEmailHmac(emailHmac.ofEmail(body.email()))
                .map(u -> {
                    audit.record(AuditAction.ADMIN_DATA_ACCESS, adminId, u.getId(), "user-lookup");
                    return ResponseEntity.ok(new UserSummary(u.getId(), u.getRole().name(), u.getStatus().name(),
                            u.getCreatedAt()));
                })
                .orElseGet(() -> ResponseEntity.notFound().build());
    }
}
