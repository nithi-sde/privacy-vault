package dev.nithish.privacyvault.dsar;

import io.swagger.v3.oas.annotations.tags.Tag;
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
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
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
@Tag(name = "Requests", description = "Your export and deletion requests (Art. 15, 17, 20)")
@RestController
@RequestMapping("/api/v1/dsar")
public class DsarController {

    public record CreateRequest(@NotNull DsarType type) {
    }

    /** What the data subject sees. The rejection reason is included (FR-6.6). */
    public record DsarView(UUID id, DsarType type, DsarStatus status, Instant receivedAt, Instant dueAt,
            Instant verifiedAt, Instant completedAt, Instant executeAfter, String reason,
            Boolean downloadAvailable, Instant downloadExpiresAt) {
        static DsarView of(DsarRequest r) {
            return of(r, null, null);
        }

        static DsarView of(DsarRequest r, ExportFile file, Instant now) {
            return new DsarView(r.getId(), r.getType(), r.getStatus(), r.getReceivedAt(), r.getDueAt(),
                    r.getVerifiedAt(), r.getCompletedAt(), r.getExecuteAfter(), r.getReason(),
                    file == null ? null : file.isAvailable(now), file == null ? null : file.getExpiresAt());
        }
    }

    private final DsarService dsar;
    private final ExportService exports;

    public DsarController(DsarService dsar, ExportService exports) {
        this.dsar = dsar;
        this.exports = exports;
    }

    private DsarView view(DsarRequest r) {
        var file = r.getType() == DsarType.EXPORT ? exports.fileFor(r.getId()).orElse(null) : null;
        return DsarView.of(r, file, dsar.now());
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
        return dsar.mine(CurrentUser.of(jwt).id()).stream().map(this::view).toList();
    }

    @GetMapping("/{id}")
    @PreAuthorize(Roles.ANY_USER)
    DsarView one(@AuthenticationPrincipal Jwt jwt, @PathVariable UUID id) {
        return view(dsar.mine(CurrentUser.of(jwt).id(), id));
    }

    /**
     * FR-6.4 one-time download. POST: it changes state (the export is consumed) and must never be prefetched or
     * cached. Authenticated with the bearer token, so no secret ever appears in a URL.
     */
    @PostMapping("/{id}/export/download")
    @PreAuthorize(Roles.ANY_USER)
    ResponseEntity<byte[]> download(@AuthenticationPrincipal Jwt jwt, @PathVariable UUID id) {
        var me = CurrentUser.of(jwt);
        dsar.mine(me.id(), id); // 404 unless it is the caller's own request
        var d = exports.download(me.id(), id);
        String fileName = "privacyvault-export-" + d.createdAt().toString().substring(0, 10) + ".zip";
        return ResponseEntity.ok()
                .contentType(MediaType.parseMediaType("application/zip"))
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + fileName + "\"")
                .cacheControl(CacheControl.noStore())
                .body(d.zip());
    }

    @PostMapping("/{id}/cancel")
    @PreAuthorize(Roles.ANY_USER)
    DsarView cancel(@AuthenticationPrincipal Jwt jwt, @PathVariable UUID id) {
        return DsarView.of(dsar.cancel(CurrentUser.of(jwt).id(), id));
    }
}
