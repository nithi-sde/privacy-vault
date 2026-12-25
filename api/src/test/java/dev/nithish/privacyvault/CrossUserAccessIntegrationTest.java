package dev.nithish.privacyvault;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import dev.nithish.privacyvault.auth.Role;
import dev.nithish.privacyvault.auth.UserProvisioningService;
import dev.nithish.privacyvault.auth.UserProvisioningService.GithubProfile;
import dev.nithish.privacyvault.auth.jwt.AccessTokenService;
import dev.nithish.privacyvault.consent.ConsentService;
import dev.nithish.privacyvault.consent.ConsentSource;
import dev.nithish.privacyvault.session.SessionService;
import dev.nithish.privacyvault.support.IntegrationTestSupport;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;

/**
 * Acceptance criteria "User A cannot access user B's data anywhere" and "DB shows only ciphertext".
 * Every user-facing GET endpoint is called as A, and the response must not contain any trace of B.
 * New user-facing endpoints must be added to USER_GETS.
 */
class CrossUserAccessIntegrationTest extends IntegrationTestSupport {

    static final List<String> USER_GETS = List.of(
            "/api/v1/me", "/api/v1/profile", "/api/v1/sessions", "/api/v1/consents", "/api/v1/consents/history",
            "/api/v1/dsar", "/api/v1/activity");

    @Autowired MockMvc mvc;
    @Autowired UserProvisioningService provisioning;
    @Autowired SessionService sessions;
    @Autowired AccessTokenService accessTokens;
    @Autowired ConsentService consents;
    @Autowired JdbcTemplate jdbc;

    UUID bId;
    UUID bSession;
    String aBearer;

    @BeforeEach
    void twoUsersWithData() {
        var a = provisioning.loginGithubUser(8001, new GithubProfile("a.cross@example.com", "Anna Cross"));
        var b = provisioning.loginGithubUser(8002, new GithubProfile("b.cross@example.com", "Bert Cross"));
        bId = b.getId();
        bSession = sessions.create(b.getId(), "B device", "203.0.113.0").id();
        consents.record(b.getId(), "research_contact", true, ConsentSource.WEB);
        aBearer = "Bearer " + accessTokens.issue(a.getId(), Role.USER,
                sessions.create(a.getId(), "A device", "198.51.100.0").id()).token();
    }

    @Test
    void noUserFacingEndpointLeaksAnotherUsersData() throws Exception {
        for (String path : USER_GETS) {
            var res = mvc.perform(get(path).header("Authorization", aBearer)).andReturn().getResponse();
            assertThat(res.getStatus()).as(path).isEqualTo(200);
            assertThat(res.getContentAsString()).as(path)
                    .doesNotContain(bId.toString()).doesNotContain(bSession.toString())
                    .doesNotContain("b.cross@example.com").doesNotContain("Bert Cross");
        }
    }

    @Test
    void userCannotReachAnyAdminEndpoint() throws Exception {
        for (String path : List.of("/api/v1/admin/users/" + bId + "/consents/history", "/api/v1/admin/dsar",
                "/api/v1/admin/audit")) {
            assertThat(mvc.perform(get(path).header("Authorization", aBearer)).andReturn().getResponse().getStatus())
                    .as(path).isEqualTo(403);
        }
        assertThat(mvc.perform(post("/api/v1/admin/users/lookup").header("Authorization", aBearer)
                        .contentType("application/json").content("{\"email\":\"b.cross@example.com\"}"))
                .andReturn().getResponse().getStatus()).isEqualTo(403);
    }

    @Test
    void noTextColumnInTheWholeDatabaseContainsPlaintextPii() {
        List<String[]> columns = jdbc.query("""
                select table_name, column_name from information_schema.columns
                where table_schema = 'public' and data_type in ('text', 'character varying')
                  and table_name <> 'flyway_schema_history'""",
                (rs, i) -> new String[] {rs.getString(1), rs.getString(2)});
        assertThat(columns).isNotEmpty();
        for (String[] c : columns) {
            // identifiers come from information_schema, not from input
            Integer hits = jdbc.queryForObject("select count(*) from \"" + c[0] + "\" where \"" + c[1]
                    + "\" ilike any (array['%cross@example.com%', '%Anna Cross%', '%Bert Cross%'])", Integer.class);
            assertThat(hits).as(c[0] + "." + c[1]).isZero();
        }
    }
}
