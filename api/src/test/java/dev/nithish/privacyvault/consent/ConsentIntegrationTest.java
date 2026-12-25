package dev.nithish.privacyvault.consent;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.hamcrest.Matchers.hasSize;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import dev.nithish.privacyvault.auth.Role;
import dev.nithish.privacyvault.auth.UserProvisioningService;
import dev.nithish.privacyvault.auth.jwt.AccessTokenService;
import dev.nithish.privacyvault.session.SessionService;
import dev.nithish.privacyvault.support.IntegrationTestSupport;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.support.TransactionTemplate;

/** FR-4.1 - 4.3, 4.5 against real Postgres, including the database-enforced insert-only rule. */
class ConsentIntegrationTest extends IntegrationTestSupport {

    @Autowired MockMvc mvc;
    @Autowired UserProvisioningService provisioning;
    @Autowired SessionService sessions;
    @Autowired AccessTokenService accessTokens;
    @Autowired JdbcTemplate jdbc;
    @Autowired TransactionTemplate tx;

    private record U(UUID id, String bearer) {
    }

    private U user(long githubId, Role role) {
        var u = provisioning.loginGithubUser(githubId);
        var s = sessions.create(u.getId(), "d", "ip");
        return new U(u.getId(), "Bearer " + accessTokens.issue(u.getId(), role, s.id()).token());
    }

    private void change(U u, String purpose, boolean granted) throws Exception {
        mvc.perform(post("/api/v1/consents/" + purpose).header("Authorization", u.bearer())
                        .contentType(MediaType.APPLICATION_JSON).content("{\"granted\":" + granted + "}"))
                .andExpect(status().isCreated());
    }

    @Test
    void seededPurposesAreListedWithPolicyVersions() throws Exception {
        var u = user(7001, Role.USER);
        mvc.perform(get("/api/v1/consent-purposes").header("Authorization", u.bearer()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(3)))
                .andExpect(jsonPath("$[0].code").value("product_updates"))
                .andExpect(jsonPath("$[0].policyVersion").value("2026-12-01"));
    }

    @Test
    void nothingIsGrantedByDefault_optIn() throws Exception {
        var u = user(7002, Role.USER);
        mvc.perform(get("/api/v1/consents").header("Authorization", u.bearer()))
                .andExpect(jsonPath("$[*].granted").value(org.hamcrest.Matchers.everyItem(
                        org.hamcrest.Matchers.is(false))));
    }

    @Test
    void grantThenWithdrawGivesTwoHistoryRecordsWithPolicyVersionAndTheLatestWins() throws Exception {
        var u = user(7003, Role.USER);
        change(u, "product_updates", true);
        change(u, "product_updates", false);

        mvc.perform(get("/api/v1/consents/history").header("Authorization", u.bearer()))
                .andExpect(jsonPath("$", hasSize(2)))
                .andExpect(jsonPath("$[0].granted").value(false))   // newest first
                .andExpect(jsonPath("$[1].granted").value(true))
                .andExpect(jsonPath("$[0].policyVersion").value("2026-12-01"))
                .andExpect(jsonPath("$[0].source").value("WEB"));
        mvc.perform(get("/api/v1/consents").header("Authorization", u.bearer()))
                .andExpect(jsonPath("$[?(@.purpose == 'product_updates')].granted").value(false));
        assertThat(jdbc.queryForObject("select count(*) from consent_records where user_id = ?", Integer.class, u.id()))
                .isEqualTo(2);
    }

    @Test
    void unknownPurposeIs404AndMalformedInputIs400() throws Exception {
        var u = user(7004, Role.USER);
        mvc.perform(post("/api/v1/consents/does_not_exist").header("Authorization", u.bearer())
                        .contentType(MediaType.APPLICATION_JSON).content("{\"granted\":true}"))
                .andExpect(status().isNotFound());
        mvc.perform(post("/api/v1/consents/Bad-Code!").header("Authorization", u.bearer())
                        .contentType(MediaType.APPLICATION_JSON).content("{\"granted\":true}"))
                .andExpect(status().isBadRequest());
        mvc.perform(post("/api/v1/consents/product_updates").header("Authorization", u.bearer())
                        .contentType(MediaType.APPLICATION_JSON).content("{}"))
                .andExpect(status().isBadRequest());
    }

    @Test
    void theDatabaseRejectsUpdatesAndDeletesOfConsentRecords() throws Exception {
        var u = user(7005, Role.USER);
        change(u, "usage_analytics", true);

        assertThatThrownBy(() -> jdbc.update("update consent_records set granted = false where user_id = ?", u.id()))
                .rootCause().hasMessageContaining("append-only");
        assertThatThrownBy(() -> jdbc.update("delete from consent_records where user_id = ?", u.id()))
                .rootCause().hasMessageContaining("append-only");
        assertThatThrownBy(() -> jdbc.execute("truncate consent_records")).rootCause().hasMessageContaining("append-only");
        // Erasure is the only way, and only inside a transaction that says so.
        tx.executeWithoutResult(s -> {
            jdbc.execute("set local pv.erasure = 'on'");
            jdbc.update("delete from consent_records where user_id = ?", u.id());
        });
        assertThat(jdbc.queryForObject("select count(*) from consent_records where user_id = ?", Integer.class, u.id()))
                .isZero();
    }

    @Test
    void userACannotSeeUserBsConsentsAndOnlyAdminsCanReadAnotherUsersHistory() throws Exception {
        var a = user(7006, Role.USER);
        var b = user(7007, Role.USER);
        var admin = user(7008, Role.PRIVACY_ADMIN);
        change(b, "research_contact", true);

        mvc.perform(get("/api/v1/consents/history").header("Authorization", a.bearer()))
                .andExpect(jsonPath("$", hasSize(0)));
        mvc.perform(get("/api/v1/admin/users/" + b.id() + "/consents/history").header("Authorization", a.bearer()))
                .andExpect(status().isForbidden());
        mvc.perform(get("/api/v1/admin/users/" + b.id() + "/consents/history").header("Authorization", admin.bearer()))
                .andExpect(status().isOk()).andExpect(jsonPath("$", hasSize(1)));
    }
}
