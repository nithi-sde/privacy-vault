package dev.nithish.privacyvault.auth;

import dev.nithish.privacyvault.common.Roles;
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

    public AdminUserController(UserRepository users, EmailHmac emailHmac) {
        this.users = users;
        this.emailHmac = emailHmac;
    }

    @PostMapping("/lookup")
    @PreAuthorize(Roles.ADMIN)
    ResponseEntity<UserSummary> lookup(@Valid @RequestBody LookupRequest body) {
        return users.findByEmailHmac(emailHmac.ofEmail(body.email()))
                .map(u -> ResponseEntity.ok(new UserSummary(u.getId(), u.getRole().name(), u.getStatus().name(),
                        u.getCreatedAt())))
                .orElseGet(() -> ResponseEntity.notFound().build());
    }
}
