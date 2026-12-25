package dev.nithish.privacyvault.auth;

import io.swagger.v3.oas.annotations.tags.Tag;
import dev.nithish.privacyvault.common.CurrentUser;
import dev.nithish.privacyvault.common.Roles;
import dev.nithish.privacyvault.crypto.PiiValue;
import java.time.Instant;
import java.util.UUID;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** FR-9.1 profile: the caller's own decrypted profile. Always the token's user id; no id parameter exists. */
@Tag(name = "Profile", description = "Your profile (stored encrypted)")
@RestController
@RequestMapping("/api/v1/profile")
public class ProfileController {

    public record ProfileResponse(UUID id, long githubId, String email, String name, String role,
            Instant createdAt, Instant lastActiveAt) {
    }

    private final UserRepository users;

    public ProfileController(UserRepository users) {
        this.users = users;
    }

    @GetMapping
    @PreAuthorize(Roles.ANY_USER)
    ResponseEntity<ProfileResponse> profile(@AuthenticationPrincipal Jwt jwt) {
        var me = CurrentUser.of(jwt);
        return users.findById(me.id())
                .map(u -> ResponseEntity.ok().cacheControl(CacheControl.noStore()) // PII: never cached
                        .body(new ProfileResponse(u.getId(), u.getGithubId(), plain(u.getEmail()), plain(u.getName()),
                                u.getRole().name(), u.getCreatedAt(), u.getLastActiveAt())))
                .orElseGet(() -> ResponseEntity.notFound().build());
    }

    static String plain(PiiValue v) {
        return v == null ? null : v.value();
    }
}
