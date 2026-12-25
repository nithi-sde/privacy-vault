package dev.nithish.privacyvault.dsar;

import dev.nithish.privacyvault.audit.AuditAction;
import dev.nithish.privacyvault.audit.AuditService;
import dev.nithish.privacyvault.auth.UserRepository;
import dev.nithish.privacyvault.crypto.DataKeyService;
import dev.nithish.privacyvault.crypto.EmailHmac;
import dev.nithish.privacyvault.session.SessionService;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Instant;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * FR-6.5 / FR-5.5 right to erasure, executed when the 7-day grace period of a VERIFIED deletion request is over:
 *
 *   1. in ONE transaction: crypto-shred the data key, delete the user's rows, write a tombstone (no PII),
 *      mark the request COMPLETED. Either all of it happens or none of it.
 *   2. after commit: revoke every session (Redis), so the user is logged out everywhere at once. Done after the
 *      commit so that a user whose last-second cancel wins the race is not logged out for nothing. If Redis fails
 *      here, the leftover session points at an account that no longer exists and idles out within 30 minutes.
 *
 * Crypto-shredding first means that even copies we cannot delete (database backups, the encrypted export ZIP)
 * become unreadable. The DSAR row itself stays (user_id nulled) as the record that the request was honoured.
 * Audit rows keep the old user id, a random UUID that no longer links to any person.
 */
@Service
public class ErasureService {

    private static final Logger log = LoggerFactory.getLogger(ErasureService.class);

    private final DsarRepository requests;
    private final UserRepository users;
    private final SessionService sessions;
    private final DataKeyService keys;
    private final EmailHmac hmac;
    private final JdbcTemplate jdbc;
    private final TransactionTemplate tx;
    private final Clock clock;
    private final AuditService audit;

    public ErasureService(DsarRepository requests, UserRepository users, SessionService sessions, DataKeyService keys,
            EmailHmac hmac, JdbcTemplate jdbc, TransactionTemplate tx, Clock clock, AuditService audit) {
        this.audit = audit;
        this.requests = requests;
        this.users = users;
        this.sessions = sessions;
        this.keys = keys;
        this.hmac = hmac;
        this.jdbc = jdbc;
        this.tx = tx;
        this.clock = clock;
    }

    /** Scheduled. Returns how many accounts were erased. Logs counts and request ids only (no PII). */
    public int executeDue() {
        int erased = 0;
        for (DsarRequest r : requests.findByTypeAndStatusAndExecuteAfterLessThanEqual(DsarType.DELETION,
                DsarStatus.VERIFIED, clock.instant())) {
            try {
                if (erase(r.getId())) {
                    erased++;
                }
            } catch (org.springframework.orm.ObjectOptimisticLockingFailureException e) {
                // The user cancelled (or an admin rejected) at the same moment and won: nothing was erased.
                log.warn("Erasure of request {} skipped: request changed concurrently", r.getId());
            } catch (RuntimeException e) {
                log.error("Erasure failed for request {}", r.getId(), e); // nothing erased (rolled back); retried
            }
        }
        if (erased > 0) {
            log.info("job=erasure erased={}", erased);
        }
        return erased;
    }

    boolean erase(UUID requestId) {
        var pending = requests.findById(requestId).orElseThrow(DsarNotFoundException::new);
        UUID userId = pending.getUserId();
        if (pending.getStatus() != DsarStatus.VERIFIED || userId == null) {
            return false;
        }
        Boolean done = tx.execute(status -> {
            var r = requests.findById(requestId).orElseThrow(DsarNotFoundException::new);
            if (r.getStatus() != DsarStatus.VERIFIED) {
                return false; // cancelled or rejected meanwhile
            }
            var user = users.findById(userId).orElse(null);
            Instant now = clock.instant();
            r.moveTo(DsarStatus.IN_PROGRESS, now);
            r.moveTo(DsarStatus.COMPLETED, now);
            r.detachSubject();
            requests.saveAndFlush(r); // version check: a concurrent cancel makes this fail and roll back

            keys.shred(userId);                                  // FR-5.5 crypto-shredding
            jdbc.execute("set local pv.erasure = 'on'");         // the only way past the insert-only triggers
            jdbc.update("delete from consent_records where user_id = ?", userId);
            jdbc.update("delete from refresh_tokens where user_id = ?", userId);
            jdbc.update("update export_files set content_enc = null, user_id = null where user_id = ?", userId);
            jdbc.update("update dsar_requests set user_id = null where user_id = ?", userId);
            jdbc.update("delete from users where id = ?", userId);
            String ref = user == null ? "unknown" : hmac.of("github", Long.toString(user.getGithubId()));
            jdbc.update("insert into tombstones (request_id, user_ref_hash, deleted_at) values (?, ?, ?)",
                    requestId, ref, Timestamp.from(now));
            audit.record(AuditAction.ACCOUNT_ERASED, null, userId, "dsar:" + requestId);
            audit.record(AuditAction.DSAR_COMPLETED, null, userId, "dsar:" + requestId);
            return true;
        });
        if (Boolean.TRUE.equals(done)) {
            try {
                sessions.revokeAll(userId);
            } catch (RuntimeException e) {
                log.error("Erasure of request {} committed but session revocation failed", requestId, e);
            }
            return true;
        }
        return false;
    }
}
