package dev.nithish.privacyvault.audit;

import io.swagger.v3.oas.annotations.tags.Tag;
import dev.nithish.privacyvault.common.CurrentUser;
import dev.nithish.privacyvault.common.Roles;
import jakarta.persistence.criteria.Predicate;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.format.annotation.DateTimeFormat;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/** FR-8.4: users see their own events; admins search all. */
@Tag(name = "Activity", description = "Audit events: your own activity, and the full log for admins (FR-8.4)")
@RestController
@Validated
@RequestMapping("/api/v1")
public class ActivityController {

    /** What a user sees: who did it is reduced to you / an administrator / the system (admin ids stay private). */
    public record ActivityView(Instant at, AuditAction action, String target, String ipTrunc, AuditResult result,
            String by) {
    }

    public record AuditView(UUID id, Instant ts, UUID actorId, UUID subjectId, AuditAction action, String target,
            String ipTrunc, AuditResult result) {
        static AuditView of(AuditEvent e) {
            return new AuditView(e.getId(), e.getTs(), e.getActorId(), e.getSubjectId(), e.getAction(),
                    e.getTarget(), e.getIpTrunc(), e.getResult());
        }
    }

    private final AuditRepository events;

    public ActivityController(AuditRepository events) {
        this.events = events;
    }

    @GetMapping("/activity")
    @PreAuthorize(Roles.ANY_USER)
    @Transactional(readOnly = true)
    List<ActivityView> mine(@AuthenticationPrincipal Jwt jwt,
            @RequestParam(defaultValue = "0") @Min(0) int page,
            @RequestParam(defaultValue = "50") @Min(1) @Max(100) int size) {
        UUID me = CurrentUser.of(jwt).id();
        return events.findForUser(me, PageRequest.of(page, size)).stream()
                .map(e -> new ActivityView(e.getTs(), e.getAction(), e.getTarget(), e.getIpTrunc(), e.getResult(),
                        e.getActorId() == null ? "system" : e.getActorId().equals(me) ? "you" : "administrator"))
                .toList();
    }

    /** All filters optional; built as a JPA Criteria query, so every value is a bound parameter. */
    @GetMapping("/admin/audit")
    @PreAuthorize(Roles.ADMIN)
    @Transactional(readOnly = true)
    List<AuditView> search(@RequestParam(required = false) UUID actorId,
            @RequestParam(required = false) UUID subjectId,
            @RequestParam(required = false) AuditAction action,
            @RequestParam(required = false) AuditResult result,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) Instant from,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) Instant to,
            @RequestParam(defaultValue = "0") @Min(0) int page,
            @RequestParam(defaultValue = "50") @Min(1) @Max(200) int size) {
        Specification<AuditEvent> spec = (root, query, cb) -> {
            List<Predicate> p = new ArrayList<>();
            if (actorId != null) p.add(cb.equal(root.get("actorId"), actorId));
            if (subjectId != null) p.add(cb.equal(root.get("subjectId"), subjectId));
            if (action != null) p.add(cb.equal(root.get("action"), action));
            if (result != null) p.add(cb.equal(root.get("result"), result));
            if (from != null) p.add(cb.greaterThanOrEqualTo(root.get("ts"), from));
            if (to != null) p.add(cb.lessThan(root.get("ts"), to));
            return cb.and(p.toArray(Predicate[]::new));
        };
        return events.findAll(spec, PageRequest.of(page, size, Sort.by(Sort.Direction.DESC, "ts"))).stream()
                .map(AuditView::of).toList();
    }
}
