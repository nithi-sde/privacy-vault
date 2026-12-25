package dev.nithish.privacyvault.dsar;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.jayway.jsonpath.JsonPath;
import dev.nithish.privacyvault.auth.Role;
import dev.nithish.privacyvault.auth.UserProvisioningService;
import dev.nithish.privacyvault.auth.jwt.AccessTokenService;
import dev.nithish.privacyvault.session.SessionService;
import dev.nithish.privacyvault.support.IntegrationTestSupport;
import dev.nithish.privacyvault.support.MutableClock;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;

/**
 * FR-7.1 daily deadline flags, against real Postgres. Other test classes share the database, so assertions look
 * at this test's own requests (by id / audit target), never at global totals.
 */
class DeadlineIntegrationTest extends IntegrationTestSupport {

    @Autowired DeadlineService deadlines;
    @Autowired DsarRepository requests;
    @Autowired UserProvisioningService provisioning;
    @Autowired SessionService sessions;
    @Autowired AccessTokenService accessTokens;
    @Autowired JdbcTemplate jdbc;
    @Autowired MutableClock clock;
    @Autowired MockMvc mvc;

    @AfterEach
    void resetClock() {
        clock.reset();
    }

    private DsarRequest request(long githubId, Duration age) {
        var user = provisioning.loginGithubUser(githubId);
        return requests.save(DsarRequest.received(user.getId(), DsarType.EXPORT, Instant.now().minus(age)));
    }

    private int auditCount(String action, UUID requestId) {
        return jdbc.queryForObject("select count(*) from audit_log where action = ? and target = ?", Integer.class,
                action, "dsar:" + requestId);
    }

    private DeadlineFlag alertOf(UUID id) {
        return requests.findById(id).orElseThrow().getDeadlineAlert();
    }

    private String bearer(long githubId, Role role) {
        var u = provisioning.loginGithubUser(githubId);
        var s = sessions.create(u.getId(), "d", "ip");
        return "Bearer " + accessTokens.issue(u.getId(), role, s.id()).token();
    }

    @Test
    void sixDaysLeftRaisesOneWarningAndRunningAgainAddsNothing() {
        var r = request(19001, Duration.ofDays(24)); // due in 6 days

        deadlines.flagDue();
        deadlines.flagDue();

        assertThat(alertOf(r.getId())).isEqualTo(DeadlineFlag.WARNING);
        assertThat(auditCount("DSAR_DEADLINE_WARNING", r.getId())).isEqualTo(1);
        assertThat(auditCount("DSAR_DEADLINE_OVERDUE", r.getId())).isZero();
    }

    @Test
    void aWarnedRequestEscalatesToOverdueOnceItsDeadlinePasses() {
        var r = request(19002, Duration.ofDays(25));
        deadlines.flagDue();

        clock.advance(Duration.ofDays(6)); // one day past due_at
        deadlines.flagDue();
        deadlines.flagDue();

        assertThat(alertOf(r.getId())).isEqualTo(DeadlineFlag.OVERDUE);
        assertThat(auditCount("DSAR_DEADLINE_WARNING", r.getId())).isEqualTo(1);
        assertThat(auditCount("DSAR_DEADLINE_OVERDUE", r.getId())).isEqualTo(1);
        var event = jdbc.queryForMap("select actor_id, subject_id from audit_log where action = "
                + "'DSAR_DEADLINE_OVERDUE' and target = ?", "dsar:" + r.getId());
        assertThat(event.get("actor_id")).as("raised by the system").isNull();
        assertThat(event.get("subject_id")).isEqualTo(r.getUserId());
    }

    @Test
    void anOverdueRequestNeverSeenBeforeGoesStraightToOverdue() {
        var r = request(19003, Duration.ofDays(31));

        deadlines.flagDue();

        assertThat(alertOf(r.getId())).isEqualTo(DeadlineFlag.OVERDUE);
        assertThat(auditCount("DSAR_DEADLINE_WARNING", r.getId())).isZero();
        assertThat(auditCount("DSAR_DEADLINE_OVERDUE", r.getId())).isEqualTo(1);
    }

    @Test
    void requestsWithTimeLeftAndClosedRequestsAreNeverFlagged() {
        var fresh = request(19004, Duration.ofDays(1));
        var closed = request(19005, Duration.ofDays(40));
        closed.reject("Duplicate request", Instant.now());
        requests.save(closed);

        deadlines.flagDue();

        assertThat(alertOf(fresh.getId())).isNull();
        assertThat(alertOf(closed.getId())).isNull();
        assertThat(auditCount("DSAR_DEADLINE_OVERDUE", closed.getId())).isZero();
    }

    @Test
    void savingAStaleCopyOfTheRequestDoesNotResetTheAlert() {
        var r = request(19006, Duration.ofDays(24));
        var stale = requests.findById(r.getId()).orElseThrow(); // loaded before the job ran
        deadlines.flagDue();

        stale.moveTo(DsarStatus.VERIFIED, Instant.now()); // e.g. an admin action on its own copy
        requests.save(stale);
        deadlines.flagDue();

        assertThat(alertOf(r.getId())).isEqualTo(DeadlineFlag.WARNING);
        assertThat(auditCount("DSAR_DEADLINE_WARNING", r.getId())).isEqualTo(1);
    }

    @Test
    void adminSeesDeadlineCountsUsersAndAnonymousCallersDoNot() throws Exception {
        request(19007, Duration.ofDays(24)); // warning
        request(19008, Duration.ofDays(35)); // overdue

        var body = mvc.perform(get("/api/v1/admin/dsar/deadlines")
                        .header("Authorization", bearer(19009, Role.PRIVACY_ADMIN)))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        assertThat((Integer) JsonPath.read(body, "$.warning")).isGreaterThanOrEqualTo(1);
        assertThat((Integer) JsonPath.read(body, "$.overdue")).isGreaterThanOrEqualTo(1);

        mvc.perform(get("/api/v1/admin/dsar/deadlines").header("Authorization", bearer(19010, Role.USER)))
                .andExpect(status().isForbidden());
        mvc.perform(get("/api/v1/admin/dsar/deadlines")).andExpect(status().isUnauthorized());
    }
}
