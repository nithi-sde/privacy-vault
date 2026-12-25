package dev.nithish.privacyvault.audit;

import dev.nithish.privacyvault.common.ClientIp;
import java.time.Clock;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/**
 * FR-8.1 / 8.2. Two ways to write, on purpose:
 *
 *   record(...)            joins the caller's transaction: "consent granted" is committed together with the
 *                          consent record, or not at all. No audit row for something that did not happen.
 *   recordIndependent(...) own transaction (REQUIRES_NEW): failures and security events (token reuse, failed
 *                          login, denied step-up) must be kept even when the request itself fails or rolls back.
 *
 * The client IP is taken from the current request (truncated) and is null for background jobs.
 * Targets are references such as "dsar:{id}", "session:{id}", "consent:product_updates": never PII values.
 */
@Service
public class AuditService {

    private final AuditRepository events;
    private final Clock clock;

    public AuditService(AuditRepository events, Clock clock) {
        this.events = events;
        this.clock = clock;
    }

    @Transactional(propagation = Propagation.REQUIRED)
    public void record(AuditAction action, UUID actorId, UUID subjectId, String target) {
        save(action, actorId, subjectId, target, AuditResult.SUCCESS);
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void recordIndependent(AuditAction action, UUID actorId, UUID subjectId, String target,
            AuditResult result) {
        save(action, actorId, subjectId, target, result);
    }

    private void save(AuditAction action, UUID actorId, UUID subjectId, String target, AuditResult result) {
        events.save(new AuditEvent(clock.instant(), actorId, subjectId, action,
                target == null || target.length() <= 100 ? target : target.substring(0, 100),
                ClientIp.currentTruncated(), result));
    }
}
