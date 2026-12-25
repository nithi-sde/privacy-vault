package dev.nithish.privacyvault.dsar;

import static org.assertj.core.api.Assertions.assertThat;

import dev.nithish.privacyvault.auth.UserProvisioningService;
import dev.nithish.privacyvault.auth.UserProvisioningService.GithubProfile;
import dev.nithish.privacyvault.auth.UserRepository;
import dev.nithish.privacyvault.consent.ConsentService;
import dev.nithish.privacyvault.consent.ConsentSource;
import dev.nithish.privacyvault.session.SessionInfo;
import dev.nithish.privacyvault.session.SessionService;
import dev.nithish.privacyvault.support.IntegrationTestSupport;
import dev.nithish.privacyvault.support.MutableClock;
import java.time.Duration;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;

/** Day 17: the whole data-subject lifecycle, and the cancel-vs-erasure race. */
class GdprLifecycleIntegrationTest extends IntegrationTestSupport {

    @Autowired UserProvisioningService provisioning;
    @Autowired UserRepository users;
    @Autowired SessionService sessions;
    @Autowired ConsentService consents;
    @Autowired DsarService dsar;
    @Autowired ExportService exports;
    @Autowired ErasureService erasure;
    @Autowired JdbcTemplate jdbc;
    @Autowired MutableClock clock;

    @AfterEach
    void resetClock() {
        clock.reset();
    }

    private SessionInfo steppedUpSession(UUID userId) {
        var s = sessions.create(userId, "d", "ip");
        sessions.markStepUp(s.id(), userId);
        return sessions.validate(s.id(), userId).orElseThrow();
    }

    @Test
    void signUpConsentExportEraseAndSignUpAgainAsAStranger() throws Exception {
        // sign up, consent, export
        var first = provisioning.loginGithubUser(12001, new GithubProfile("life@example.com", "Life Cycle"));
        consents.record(first.getId(), "usage_analytics", true, ConsentSource.WEB);
        var export = dsar.create(first.getId(), steppedUpSession(first.getId()), DsarType.EXPORT);
        dsar.start(UUID.randomUUID(), export.getId()); // admin id
        exports.processPending();
        var zip = exports.download(first.getId(), export.getId()).zip();
        assertThat(dev.nithish.privacyvault.support.Zips.unzip(zip)).containsKey("profile.json");

        // erase
        var deletion = dsar.create(first.getId(), steppedUpSession(first.getId()), DsarType.DELETION);
        clock.advance(Duration.ofDays(7).plusMinutes(1));
        erasure.executeDue();
        assertThat(users.findById(first.getId())).isEmpty();
        assertThat(jdbc.queryForObject("select count(*) from tombstones where request_id = ?", Integer.class,
                deletion.getId())).isEqualTo(1);

        // the same GitHub account signs in again: a brand-new account with nothing from before
        var again = provisioning.loginGithubUser(12001, new GithubProfile("life@example.com", "Life Cycle"));
        assertThat(again.getId()).isNotEqualTo(first.getId());
        assertThat(consents.history(again.getId())).isEmpty();
        assertThat(dsar.mine(again.getId())).isEmpty();
    }

    @Test
    void cancelRacingTheErasureJobEndsInExactlyOneConsistentOutcome() throws Exception {
        var pool = Executors.newFixedThreadPool(2);
        try {
            for (int i = 0; i < 5; i++) {
                var u = provisioning.loginGithubUser(12100 + i, new GithubProfile("race" + i + "@example.com", "R"));
                var req = dsar.create(u.getId(), steppedUpSession(u.getId()), DsarType.DELETION);
                clock.advance(Duration.ofDays(7).plusMinutes(1));

                var go = new CountDownLatch(1);
                var cancel = pool.submit(() -> {
                    go.await();
                    try {
                        dsar.cancel(u.getId(), req.getId());
                    } catch (RuntimeException lostTheRace) {
                        // 409 / 404 for the user: the erasure won
                    }
                    return null;
                });
                var job = pool.submit(() -> {
                    go.await();
                    erasure.executeDue();
                    return null;
                });
                go.countDown();
                cancel.get(30, TimeUnit.SECONDS);
                job.get(30, TimeUnit.SECONDS);

                String status = jdbc.queryForObject("select status from dsar_requests where id = ?", String.class,
                        req.getId());
                int userRows = jdbc.queryForObject("select count(*) from users where id = ?", Integer.class,
                        u.getId());
                int keyRows = jdbc.queryForObject("select count(*) from user_keys where user_id = ?", Integer.class,
                        u.getId());
                if ("CANCELLED".equals(status)) {
                    assertThat(userRows).as("cancelled => account intact").isEqualTo(1);
                    assertThat(keyRows).isEqualTo(1);
                } else {
                    assertThat(status).isEqualTo("COMPLETED");
                    assertThat(userRows).as("completed => account gone").isZero();
                    assertThat(keyRows).isZero();
                }
                clock.reset();
            }
        } finally {
            pool.shutdownNow();
        }
    }
}
