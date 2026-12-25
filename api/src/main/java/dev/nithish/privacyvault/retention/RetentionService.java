package dev.nithish.privacyvault.retention;

import dev.nithish.privacyvault.audit.AuditAction;
import dev.nithish.privacyvault.audit.AuditResult;
import dev.nithish.privacyvault.audit.AuditService;
import dev.nithish.privacyvault.dsar.ExportFileRepository;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Instant;
import java.util.function.Supplier;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * FR-7.3. Applies the {@link RetentionProperties} rules. Each rule runs in its own transaction, so one failing
 * rule does not stop the others; a failed rule is reported as -1 and retried on the next run (every rule is
 * idempotent). Open requests are never touched, however old. Logs and audit entries contain counts only.
 */
@Service
public class RetentionService {

    private static final Logger log = LoggerFactory.getLogger(RetentionService.class);
    private static final String CLOSED = "('COMPLETED', 'REJECTED', 'CANCELLED')";
    private static final String CLOSED_BEFORE =
            "select id from dsar_requests where status in " + CLOSED + " and completed_at < ?";

    /** Rows affected per rule; -1 = the rule failed this run. */
    public record Report(int refreshTokens, int exportContents, int exportFiles, int auditEntries,
            int closedRequests) {

        boolean failed() {
            return refreshTokens < 0 || exportContents < 0 || exportFiles < 0 || auditEntries < 0
                    || closedRequests < 0;
        }

        /** Short form for the audit target (max 100 chars): counts only. */
        String summary() {
            return "rt=" + refreshTokens + ",exc=" + exportContents + ",exf=" + exportFiles
                    + ",audit=" + auditEntries + ",dsar=" + closedRequests;
        }
    }

    private final RetentionProperties rules;
    private final JdbcTemplate jdbc;
    private final TransactionTemplate tx;
    private final ExportFileRepository exportFiles;
    private final AuditService audit;
    private final Clock clock;

    public RetentionService(RetentionProperties rules, JdbcTemplate jdbc, TransactionTemplate tx,
            ExportFileRepository exportFiles, AuditService audit, Clock clock) {
        this.rules = rules;
        this.jdbc = jdbc;
        this.tx = tx;
        this.exportFiles = exportFiles;
        this.audit = audit;
        this.clock = clock;
    }

    public Report runOnce() {
        Instant now = clock.instant();
        var report = new Report(
                rule("refresh-tokens", () -> jdbc.update("delete from refresh_tokens where expires_at < ?",
                        ts(now.minus(rules.refreshTokensAfterExpiry())))),
                rule("export-contents", () -> exportFiles.wipeExpired(now)),
                rule("export-files", () -> jdbc.update("delete from export_files where expires_at < ?",
                        ts(now.minus(rules.exportFilesAfterExpiry())))),
                rule("audit-log", () -> {
                    jdbc.execute("set local pv.retention = 'on'"); // the only way past the append-only trigger
                    return jdbc.update("delete from audit_log where ts < ?", ts(now.minus(rules.auditLog())));
                }),
                rule("closed-requests", () -> {
                    Timestamp cutoff = ts(now.minus(rules.closedRequests()));
                    jdbc.update("delete from export_files where request_id in (" + CLOSED_BEFORE + ")", cutoff);
                    jdbc.update("delete from tombstones where request_id in (" + CLOSED_BEFORE + ")", cutoff);
                    return jdbc.update("delete from dsar_requests where status in " + CLOSED
                            + " and completed_at < ?", cutoff);
                }));
        log.info("Retention run finished: refreshTokens={} exportContents={} exportFiles={} auditEntries={} "
                + "closedRequests={}", report.refreshTokens(), report.exportContents(), report.exportFiles(),
                report.auditEntries(), report.closedRequests());
        audit.recordIndependent(AuditAction.RETENTION_RUN, null, null, report.summary(),
                report.failed() ? AuditResult.FAILURE : AuditResult.SUCCESS);
        return report;
    }

    private int rule(String name, Supplier<Integer> work) {
        try {
            Integer n = tx.execute(status -> work.get());
            return n == null ? 0 : n;
        } catch (RuntimeException e) {
            // The exception names SQL and tables, never row contents.
            log.error("Retention rule {} failed; it will be retried on the next run", name, e);
            return -1;
        }
    }

    private static Timestamp ts(Instant i) {
        return Timestamp.from(i);
    }
}
