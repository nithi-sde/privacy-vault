package dev.nithish.privacyvault.dsar;

import dev.nithish.privacyvault.audit.AuditAction;
import dev.nithish.privacyvault.audit.AuditService;
import java.time.Clock;
import java.time.Instant;
import java.util.EnumSet;
import java.util.Set;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * FR-7.1. Once a day, raise an alert for each open request that has entered the warning window (7 days or less
 * left) or is overdue. Each level is raised once per request (see dsar_requests.deadline_alert) and written to
 * the audit log; v2 will send the deadline emails from here. The admin queue shows the same flags computed live,
 * so a missed run never hides a deadline.
 */
@Service
public class DeadlineService {

    private static final Logger log = LoggerFactory.getLogger(DeadlineService.class);
    static final Set<DsarStatus> OPEN = EnumSet.of(DsarStatus.RECEIVED, DsarStatus.VERIFIED, DsarStatus.IN_PROGRESS);

    /** What one run raised. */
    public record Run(int warnings, int overdue) {
    }

    /** Live counts for the admin dashboard badges. */
    public record Summary(long warning, long overdue) {
    }

    private final DsarRepository requests;
    private final AuditService audit;
    private final Clock clock;

    public DeadlineService(DsarRepository requests, AuditService audit, Clock clock) {
        this.requests = requests;
        this.audit = audit;
        this.clock = clock;
    }

    @Transactional
    public Run flagDue() {
        Instant now = clock.instant();
        int warnings = 0;
        int overdue = 0;
        for (var r : requests.findByStatusInAndDueAtLessThanEqual(OPEN, now.plus(DeadlineFlag.WARNING_WINDOW))) {
            DeadlineFlag flag = DeadlineFlag.of(r, now);
            if (flag != DeadlineFlag.WARNING && flag != DeadlineFlag.OVERDUE) {
                continue;
            }
            if (requests.raiseDeadlineAlert(r.getId(), flag) == 1) {
                audit.record(flag == DeadlineFlag.OVERDUE ? AuditAction.DSAR_DEADLINE_OVERDUE
                        : AuditAction.DSAR_DEADLINE_WARNING, null, r.getUserId(), "dsar:" + r.getId());
                if (flag == DeadlineFlag.OVERDUE) {
                    overdue++;
                } else {
                    warnings++;
                }
            }
        }
        log.info("Deadline check raised {} warning and {} overdue alerts", warnings, overdue);
        return new Run(warnings, overdue);
    }

    @Transactional(readOnly = true)
    public Summary summary() {
        Instant now = clock.instant();
        var flags = requests.findByStatusInAndDueAtLessThanEqual(OPEN, now.plus(DeadlineFlag.WARNING_WINDOW))
                .stream().map(r -> DeadlineFlag.of(r, now)).toList();
        return new Summary(flags.stream().filter(f -> f == DeadlineFlag.WARNING).count(),
                flags.stream().filter(f -> f == DeadlineFlag.OVERDUE).count());
    }
}
