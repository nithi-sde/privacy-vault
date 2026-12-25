package dev.nithish.privacyvault.dsar;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.jayway.jsonpath.JsonPath;
import dev.nithish.privacyvault.auth.RefreshTokenService;
import dev.nithish.privacyvault.auth.Role;
import dev.nithish.privacyvault.auth.UserProvisioningService;
import dev.nithish.privacyvault.auth.UserProvisioningService.GithubProfile;
import dev.nithish.privacyvault.auth.jwt.AccessTokenService;
import dev.nithish.privacyvault.consent.ConsentService;
import dev.nithish.privacyvault.consent.ConsentSource;
import dev.nithish.privacyvault.crypto.FieldCrypto;
import dev.nithish.privacyvault.crypto.KeyShreddedException;
import dev.nithish.privacyvault.session.SessionInfo;
import dev.nithish.privacyvault.session.SessionService;
import dev.nithish.privacyvault.support.IntegrationTestSupport;
import dev.nithish.privacyvault.support.MutableClock;
import java.time.Duration;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;

/** FR-6.5, FR-5.5 and acceptance criterion "deletion cancellable for 7 days; after that data can't be decrypted". */
class ErasureIntegrationTest extends IntegrationTestSupport {

    @Autowired MockMvc mvc;
    @Autowired UserProvisioningService provisioning;
    @Autowired SessionService sessions;
    @Autowired AccessTokenService accessTokens;
    @Autowired RefreshTokenService refreshTokens;
    @Autowired ConsentService consents;
    @Autowired ErasureService erasure;
    @Autowired FieldCrypto crypto;
    @Autowired JdbcTemplate jdbc;
    @Autowired StringRedisTemplate redis;
    @Autowired MutableClock clock;

    @AfterEach
    void resetClock() {
        clock.reset();
    }

    record U(UUID id, SessionInfo session, String bearer) {
    }

    U user(long githubId, GithubProfile profile) {
        var u = provisioning.loginGithubUser(githubId, profile);
        var s = sessions.create(u.getId(), "d", "ip");
        return new U(u.getId(), s, "Bearer " + accessTokens.issue(u.getId(), Role.USER, s.id()).token());
    }

    String requestDeletion(U u) throws Exception {
        sessions.markStepUp(u.session().id(), u.id());
        String body = mvc.perform(post("/api/v1/dsar").header("Authorization", u.bearer())
                        .contentType(MediaType.APPLICATION_JSON).content("{\"type\":\"DELETION\"}"))
                .andExpect(status().isCreated()).andReturn().getResponse().getContentAsString();
        return JsonPath.read(body, "$.id");
    }

    int count(String sql, Object... args) {
        return jdbc.queryForObject(sql, Integer.class, args);
    }

    @Test
    void nothingHappensDuringTheGracePeriod() throws Exception {
        var u = user(11001, new GithubProfile("grace@example.com", "Grace Period"));
        String id = requestDeletion(u);

        clock.advance(Duration.ofDays(7).minusMinutes(1));
        erasure.executeDue();

        assertThat(count("select count(*) from users where id = ?", u.id())).isEqualTo(1);
        assertThat(jdbc.queryForObject("select status from dsar_requests where id = ?", String.class,
                UUID.fromString(id))).isEqualTo("VERIFIED");
    }

    @Test
    void aDeletionCancelledDuringTheGracePeriodIsNeverExecuted() throws Exception {
        var u = user(11002, new GithubProfile("changed.mind@example.com", "Changed Mind"));
        String id = requestDeletion(u);
        mvc.perform(post("/api/v1/dsar/" + id + "/cancel").header("Authorization", u.bearer()))
                .andExpect(status().isOk()).andExpect(jsonPath("$.status").value("CANCELLED"));

        clock.advance(Duration.ofDays(8));
        assertThat(erasure.executeDue()).isZero();

        assertThat(count("select count(*) from users where id = ?", u.id())).isEqualTo(1);
        assertThat(count("select count(*) from user_keys where user_id = ?", u.id())).isEqualTo(1);
    }

    @Test
    void afterTheGracePeriodTheAccountIsCryptoShreddedDeletedAndTombstoned() throws Exception {
        var u = user(11003, new GithubProfile("erase.me@example.com", "Erase Me"));
        consents.record(u.id(), "product_updates", true, ConsentSource.WEB);
        refreshTokens.issue(u.id(), u.session().id());
        String oldCiphertext = jdbc.queryForObject("select email_enc from users where id = ?", String.class, u.id());
        assertThat(crypto.decrypt(oldCiphertext)).isEqualTo("erase.me@example.com");
        String id = requestDeletion(u);

        clock.advance(Duration.ofDays(7).plusMinutes(1));
        assertThat(erasure.executeDue()).isGreaterThanOrEqualTo(1);

        // rows gone
        assertThat(count("select count(*) from users where id = ?", u.id())).isZero();
        assertThat(count("select count(*) from user_keys where user_id = ?", u.id())).isZero();
        assertThat(count("select count(*) from consent_records where user_id = ?", u.id())).isZero();
        assertThat(count("select count(*) from refresh_tokens where user_id = ?", u.id())).isZero();
        // sessions gone (logged out everywhere)
        assertThat(redis.hasKey("session:" + u.session().id())).isFalse();
        // a copy of the ciphertext (think: last night's backup) can no longer be decrypted
        assertThatThrownBy(() -> crypto.decrypt(oldCiphertext)).isInstanceOf(KeyShreddedException.class);
        // the request record survives without pointing at anyone, and a PII-free tombstone exists
        var req = jdbc.queryForMap("select status, user_id from dsar_requests where id = ?", UUID.fromString(id));
        assertThat(req.get("status")).isEqualTo("COMPLETED");
        assertThat(req.get("user_id")).isNull();
        String ref = jdbc.queryForObject("select user_ref_hash from tombstones where request_id = ?", String.class,
                UUID.fromString(id));
        assertThat(ref).hasSize(64).matches("[0-9a-f]+").doesNotContain("11003");
    }

    @Test
    void theDeletedUsersAccessTokenStopsWorkingImmediately() throws Exception {
        var u = user(11004, null);
        requestDeletion(u);
        clock.advance(Duration.ofDays(7).plusMinutes(1));
        // a token minted "now" (after the jump) for the old session id: still a valid JWT, but the session is gone
        var lateToken = "Bearer " + accessTokens.issue(u.id(), Role.USER, u.session().id()).token();

        erasure.executeDue();

        mvc.perform(get("/api/v1/me").header("Authorization", lateToken)).andExpect(status().isUnauthorized());
    }

    @Test
    void anAdminRejectionDuringTheGracePeriodAlsoPreventsExecution() throws Exception {
        var u = user(11005, null);
        String id = requestDeletion(u);
        var adminUser = provisioning.loginGithubUser(11006);
        var adminBearer = "Bearer " + accessTokens.issue(adminUser.getId(), Role.PRIVACY_ADMIN,
                sessions.create(adminUser.getId(), "d", "ip").id()).token();
        mvc.perform(post("/api/v1/admin/dsar/" + id + "/reject").header("Authorization", adminBearer)
                        .contentType(MediaType.APPLICATION_JSON).content("{\"reason\":\"Open legal claim.\"}"))
                .andExpect(status().isOk());

        clock.advance(Duration.ofDays(8));
        erasure.executeDue();
        assertThat(count("select count(*) from users where id = ?", u.id())).isEqualTo(1);
    }
}
