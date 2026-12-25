package dev.nithish.privacyvault.dsar;

import dev.nithish.privacyvault.audit.AuditAction;
import dev.nithish.privacyvault.audit.AuditService;
import dev.nithish.privacyvault.ratelimit.RateLimitExceededException;
import dev.nithish.privacyvault.ratelimit.RateLimitPolicy;
import dev.nithish.privacyvault.ratelimit.RateLimiter;
import dev.nithish.privacyvault.session.SessionInfo;
import dev.nithish.privacyvault.session.SessionService;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** FR-6.1 - 6.3, 6.6. User actions are always scoped to the caller; admin actions are separate methods. */
@Service
public class DsarService {

    /** FR-6.3: the GitHub re-login must be this recent. */
    public static final Duration STEP_UP_WINDOW = Duration.ofMinutes(5);
    static final Set<DsarStatus> OPEN = EnumSet.of(DsarStatus.RECEIVED, DsarStatus.VERIFIED, DsarStatus.IN_PROGRESS);

    private final DsarRepository requests;
    private final SessionService sessions;
    private final RateLimiter rateLimiter;
    private final RateLimitPolicy rateLimits;
    private final Clock clock;
    private final AuditService audit;

    public DsarService(DsarRepository requests, SessionService sessions, RateLimiter rateLimiter,
            RateLimitPolicy rateLimits, Clock clock, AuditService audit) {
        this.audit = audit;
        this.requests = requests;
        this.sessions = sessions;
        this.rateLimiter = rateLimiter;
        this.rateLimits = rateLimits;
        this.clock = clock;
    }

    /**
     * Accepts a request. The fresh GitHub re-login is the identity verification, so the request goes straight
     * from RECEIVED to VERIFIED; the step-up is consumed (one re-login, one request).
     */
    @Transactional
    public DsarRequest create(UUID userId, SessionInfo session, DsarType type) {
        Instant now = clock.instant();
        if (session == null || session.stepUpAt() == null
                || Duration.between(session.stepUpAt(), now).compareTo(STEP_UP_WINDOW) > 0
                || session.stepUpAt().isAfter(now)) {
            throw new StepUpRequiredException();
        }
        var decision = rateLimiter.tryConsume(rateLimits.dsarCreate(), "user:" + userId);
        if (!decision.allowed()) {
            throw new RateLimitExceededException(decision.retryAfterSeconds());
        }
        if (requests.existsByUserIdAndTypeAndStatusIn(userId, type, OPEN)) {
            throw new DuplicateDsarException();
        }
        var request = DsarRequest.received(userId, type, now);
        request.moveTo(DsarStatus.VERIFIED, now);
        requests.save(request);
        audit.record(AuditAction.DSAR_CREATED, userId, userId, "dsar:" + request.getId() + ":" + type);
        sessions.consumeStepUp(session.id(), userId);
        return request;
    }

    @Transactional(readOnly = true)
    public List<DsarRequest> mine(UUID userId) {
        return requests.findByUserIdOrderByReceivedAtDesc(userId);
    }

    @Transactional(readOnly = true)
    public DsarRequest mine(UUID userId, UUID id) {
        return requests.findByIdAndUserId(id, userId).orElseThrow(DsarNotFoundException::new);
    }

    /** FR-6.5: the user withdraws a request before processing starts (e.g. during the deletion grace period). */
    @Transactional
    public DsarRequest cancel(UUID userId, UUID id) {
        var r = requests.findByIdAndUserId(id, userId).orElseThrow(DsarNotFoundException::new);
        r.moveTo(DsarStatus.CANCELLED, clock.instant());
        audit.record(AuditAction.DSAR_CANCELLED, userId, userId, "dsar:" + id);
        return r;
    }

    // ---- admin ----------------------------------------------------------------------------------------

    @Transactional(readOnly = true)
    public List<DsarRequest> queue(boolean includeClosed) {
        return requests.findByStatusInOrderByDueAtAsc(includeClosed ? EnumSet.allOf(DsarStatus.class) : OPEN);
    }

    @Transactional(readOnly = true)
    public DsarRequest get(UUID id) {
        return requests.findById(id).orElseThrow(DsarNotFoundException::new);
    }

    /** Admin starts an export (the export job then builds the ZIP). Deletions are started by the grace-period job. */
    @Transactional
    public DsarRequest start(UUID adminId, UUID id) {
        var r = get(id);
        if (r.getType() != DsarType.EXPORT) {
            throw new IllegalDsarTransitionException();
        }
        r.moveTo(DsarStatus.IN_PROGRESS, clock.instant());
        audit.record(AuditAction.DSAR_STARTED, adminId, r.getUserId(), "dsar:" + id);
        return r;
    }

    /** FR-6.6: a rejection always carries a reason, which the user sees. */
    @Transactional
    public DsarRequest reject(UUID adminId, UUID id, String reason) {
        var r = get(id);
        r.reject(reason, clock.instant());
        audit.record(AuditAction.DSAR_REJECTED, adminId, r.getUserId(), "dsar:" + id);
        return r;
    }

    /** FR-8.1 "admin data access": an admin opened one request's details. */
    @Transactional
    public DsarRequest getAsAdmin(UUID adminId, UUID id) {
        var r = get(id);
        audit.record(AuditAction.ADMIN_DATA_ACCESS, adminId, r.getUserId(), "dsar:" + id);
        return r;
    }

    public Instant now() {
        return clock.instant();
    }
}
