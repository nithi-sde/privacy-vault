package dev.nithish.privacyvault.auth;

import io.swagger.v3.oas.annotations.tags.Tag;
import java.util.UUID;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** The caller's own identity, read from the verified token. No PII (those fields arrive on Days 10-11). */
@Tag(name = "Me", description = "The signed-in user")
@RestController
@RequestMapping("/api/v1")
public class MeController {

    public record MeResponse(UUID id, String role) {
    }

    @GetMapping("/me")
    @PreAuthorize("hasAnyRole('USER','PRIVACY_ADMIN','SUPER_ADMIN')")
    MeResponse me(@AuthenticationPrincipal Jwt jwt) {
        return new MeResponse(UUID.fromString(jwt.getSubject()), jwt.getClaimAsString("role"));
    }
}
