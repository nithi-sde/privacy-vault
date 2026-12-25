package dev.nithish.privacyvault.retention;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.nithish.privacyvault.auth.UserProvisioningService;
import dev.nithish.privacyvault.support.IntegrationTestSupport;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * FR-7.2 / 7.3 against real Postgres (including the append-only triggers). Rows are seeded with explicit
 * timestamps; each assertion checks this test's own rows, as other test classes share the database.
 */
@ExtendWith(OutputCaptureExtension.class)
class RetentionIntegrationTest extends IntegrationTestSupport {

    @Autowired RetentionService retention;
    @Autowired UserProvisioningService provisioning;
    @Autowired JdbcTemplate jdbc;

    private static Timestamp daysAgo(long days) {
        return Timestamp.from(Instant.now().minus(Duration.ofDays(days)));
    }

    private boolean exists(String table, String idColumn, UUID id) {
        return jdbc.queryForObject("select count(*) from " + table + " where " + idColumn + " = ?", Integer.class,
                id) == 1;
    }

    private UUID refreshToken(UUID userId, Timestamp expiresAt) {
        UUID id = UUID.randomUUID();
        jdbc.update("insert into refresh_tokens (id, user_id, family_id, session_id, token_hash, issued_at, "
                + "expires_at) values (?, ?, ?, ?, ?, ?, ?)", id, userId, UUID.randomUUID(), UUID.randomUUID(),
                UUID.randomUUID().toString().replace("-", "") + "00000000000000000000000000000000",
                expiresAt, expiresAt);
        return id;
    }

    private UUID dsar(UUID userId, String status, Timestamp receivedAt, Timestamp completedAt) {
        UUID id = UUID.randomUUID();
        jdbc.update("insert into dsar_requests (id, user_id, type, status, received_at, due_at, completed_at) "
                + "values (?, ?, 'EXPORT', ?, ?, ?, ?)", id, userId, status, receivedAt,
                Timestamp.from(receivedAt.toInstant().plus(Duration.ofDays(30))), completedAt);
        return id;
    }

    private UUID exportFile(UUID requestId, UUID userId, Timestamp expiresAt, boolean withContent) {
        UUID id = UUID.randomUUID();
        jdbc.update("insert into export_files (id, request_id, user_id, content_enc, size_bytes, created_at, "
                + "expires_at) values (?, ?, ?, ?, 3, ?, ?)", id, requestId, userId,
                withContent ? new byte[] {1, 2, 3} : null, expiresAt, expiresAt);
        return id;
    }

    private UUID audit(Timestamp ts) {
        UUID id = UUID.randomUUID();
        jdbc.update("insert into audit_log (id, ts, action, result) values (?, ?, 'LOGIN_SUCCESS', 'SUCCESS')",
                id, ts);
        return id;
    }

    @Test
    void refreshTokensGoThirtyDaysAfterExpiryNotBefore() {
        UUID user = provisioning.loginGithubUser(19101).getId();
        UUID old = refreshToken(user, daysAgo(31));
        UUID recent = refreshToken(user, daysAgo(29));

        retention.runOnce();

        assertThat(exists("refresh_tokens", "id", old)).isFalse();
        assertThat(exists("refresh_tokens", "id", recent)).isTrue();
    }

    @Test
    void expiredExportContentIsWipedAndOldExportRowsAreDeleted() {
        UUID user = provisioning.loginGithubUser(19102).getId();
        UUID justExpired = exportFile(dsar(user, "COMPLETED", daysAgo(3), daysAgo(2)), user, daysAgo(1), true);
        UUID live = exportFile(dsar(user, "COMPLETED", daysAgo(1), daysAgo(1)), user,
                Timestamp.from(Instant.now().plus(Duration.ofHours(12))), true);
        UUID ancient = exportFile(dsar(user, "COMPLETED", daysAgo(100), daysAgo(99)), user, daysAgo(91), false);

        retention.runOnce();

        assertThat(jdbc.queryForObject("select content_enc is null from export_files where id = ?", Boolean.class,
                justExpired)).as("content of an expired link is wiped").isTrue();
        assertThat(jdbc.queryForObject("select content_enc is null from export_files where id = ?", Boolean.class,
                live)).as("a link that is still valid keeps its content").isFalse();
        assertThat(exists("export_files", "id", ancient)).isFalse();
    }

    @Test
    void auditEntriesOlderThanAYearAreDeletedButOnlyTheJobMayDeleteThem() {
        UUID old = audit(daysAgo(366));
        UUID recent = audit(daysAgo(364));

        assertThatThrownBy(() -> jdbc.update("delete from audit_log where id = ?", recent))
                .as("outside the job the audit log stays append-only")
                .rootCause().hasMessageContaining("append-only");

        retention.runOnce();

        assertThat(exists("audit_log", "id", old)).isFalse();
        assertThat(exists("audit_log", "id", recent)).isTrue();
    }

    @Test
    void closedRequestsGoAfterThreeYearsWithTheirTombstoneButOpenRequestsNeverDo() {
        UUID user = provisioning.loginGithubUser(19103).getId();
        UUID oldClosed = dsar(null, "COMPLETED", daysAgo(1200), daysAgo(1190));
        jdbc.update("insert into tombstones (request_id, user_ref_hash, deleted_at) values (?, 'h', ?)",
                oldClosed, daysAgo(1190));
        UUID oldExport = exportFile(oldClosed, null, daysAgo(1189), false);
        UUID oldCancelled = dsar(user, "CANCELLED", daysAgo(1200), daysAgo(1199));
        UUID recentClosed = dsar(user, "REJECTED", daysAgo(400), daysAgo(390));
        UUID ancientButOpen = dsar(user, "IN_PROGRESS", daysAgo(1500), null);

        retention.runOnce();

        assertThat(exists("dsar_requests", "id", oldClosed)).isFalse();
        assertThat(exists("tombstones", "request_id", oldClosed)).isFalse();
        assertThat(exists("export_files", "id", oldExport)).isFalse();
        assertThat(exists("dsar_requests", "id", oldCancelled)).isFalse();
        assertThat(exists("dsar_requests", "id", recentClosed)).isTrue();
        assertThat(exists("dsar_requests", "id", ancientButOpen)).as("an open request is never deleted").isTrue();
    }

    @Test
    void consentRecordsAreNotTouchedByRetention() {
        UUID user = provisioning.loginGithubUser(19104).getId();
        jdbc.update("insert into consent_records (id, user_id, purpose_id, policy_version, granted, source, "
                + "created_at) select ?, ?, id, policy_version, true, 'WEB', ? from consent_purposes limit 1",
                UUID.randomUUID(), user, daysAgo(2000));

        retention.runOnce();

        assertThat(jdbc.queryForObject("select count(*) from consent_records where user_id = ?", Integer.class,
                user)).isEqualTo(1);
    }

    @Test
    void theRunIsAuditedAndLoggedAsCountsOnly(CapturedOutput output) {
        UUID user = provisioning.loginGithubUser(19105).getId();
        refreshToken(user, daysAgo(60));
        String hash = jdbc.queryForObject("select token_hash from refresh_tokens where user_id = ?", String.class,
                user);

        var report = retention.runOnce();

        assertThat(report.refreshTokens()).isGreaterThanOrEqualTo(1);
        assertThat(report.failed()).isFalse();
        assertThat(output).doesNotContain(hash);
        var retentionLines = output.getAll().lines().filter(l -> l.contains("Retention run finished")).toList();
        assertThat(retentionLines).isNotEmpty().allSatisfy(l -> assertThat(l)
                .contains("refreshTokens=").doesNotContain(user.toString()));
        var last = jdbc.queryForMap("select target, result, actor_id from audit_log where action = 'RETENTION_RUN' "
                + "order by ts desc limit 1");
        assertThat((String) last.get("target")).matches("rt=\\d+,exc=\\d+,exf=\\d+,audit=\\d+,dsar=\\d+");
        assertThat(last.get("result")).isEqualTo("SUCCESS");
        assertThat(last.get("actor_id")).isNull();
    }
}
