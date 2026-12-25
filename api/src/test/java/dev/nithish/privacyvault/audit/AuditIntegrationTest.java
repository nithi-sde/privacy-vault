package dev.nithish.privacyvault.audit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.not;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.jayway.jsonpath.JsonPath;
import dev.nithish.privacyvault.auth.RefreshTokenService;
import dev.nithish.privacyvault.auth.Role;
import dev.nithish.privacyvault.auth.UserProvisioningService;
import dev.nithish.privacyvault.auth.UserProvisioningService.GithubProfile;
import dev.nithish.privacyvault.auth.jwt.AccessTokenService;
import dev.nithish.privacyvault.dsar.ExportService;
import dev.nithish.privacyvault.session.SessionInfo;
import dev.nithish.privacyvault.session.SessionService;
import dev.nithish.privacyvault.support.IntegrationTestSupport;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;

/** FR-8.1, 8.2, 8.4 with real Postgres: events are written, append-only, PII-free, and correctly scoped. */
class AuditIntegrationTest extends IntegrationTestSupport {

    @Autowired MockMvc mvc;
    @Autowired UserProvisioningService provisioning;
    @Autowired SessionService sessions;
    @Autowired AccessTokenService accessTokens;
    @Autowired RefreshTokenService refreshTokens;
    @Autowired ExportService exports;
    @Autowired JdbcTemplate jdbc;
    @Autowired ObjectMapper json;

    record U(UUID id, SessionInfo session, String bearer) {
    }

    U user(long githubId, Role role, GithubProfile profile) {
        var u = provisioning.loginGithubUser(githubId, profile);
        var s = sessions.create(u.getId(), "d", "ip");
        return new U(u.getId(), s, "Bearer " + accessTokens.issue(u.getId(), role, s.id()).token());
    }

    List<String> actionsFor(UUID userId) {
        return jdbc.queryForList("select action from audit_log where actor_id = ? or subject_id = ? order by ts",
                String.class, userId, userId);
    }

    @Test
    void consentSessionAndDsarActionsAreAudited() throws Exception {
        var u = user(13001, Role.USER, null);
        var admin = user(13002, Role.PRIVACY_ADMIN, null);
        mvc.perform(post("/api/v1/consents/product_updates").header("Authorization", u.bearer())
                .contentType(MediaType.APPLICATION_JSON).content("{\"granted\":true}")).andExpect(status().isCreated());
        mvc.perform(post("/api/v1/consents/product_updates").header("Authorization", u.bearer())
                .contentType(MediaType.APPLICATION_JSON).content("{\"granted\":false}")).andExpect(status().isCreated());
        var other = sessions.create(u.id(), "other", "ip");
        mvc.perform(delete("/api/v1/sessions/" + other.id()).header("Authorization", u.bearer()))
                .andExpect(status().isNoContent());
        sessions.markStepUp(u.session().id(), u.id());
        String body = mvc.perform(post("/api/v1/dsar").header("Authorization", u.bearer())
                        .contentType(MediaType.APPLICATION_JSON).content("{\"type\":\"EXPORT\"}"))
                .andReturn().getResponse().getContentAsString();
        String id = JsonPath.read(body, "$.id");
        mvc.perform(get("/api/v1/admin/dsar/" + id).header("Authorization", admin.bearer())).andExpect(status().isOk());
        mvc.perform(post("/api/v1/admin/dsar/" + id + "/start").header("Authorization", admin.bearer()));
        exports.processPending();

        assertThat(actionsFor(u.id())).containsSubsequence("CONSENT_GRANTED", "CONSENT_WITHDRAWN", "SESSION_REVOKED",
                "DSAR_CREATED", "ADMIN_DATA_ACCESS", "DSAR_STARTED", "EXPORT_GENERATED", "DSAR_COMPLETED");
        var access = jdbc.queryForMap("select actor_id, subject_id, target, result from audit_log "
                + "where action = 'ADMIN_DATA_ACCESS' and subject_id = ?", u.id());
        assertThat(access.get("actor_id")).isEqualTo(admin.id());
        assertThat(access.get("target")).isEqualTo("dsar:" + id);
        assertThat(access.get("result")).isEqualTo("SUCCESS");
    }

    @Test
    void refreshTokenReuseIsAuditedEvenThoughTheRequestFails() {
        var u = user(13003, Role.USER, null);
        var first = refreshTokens.issue(u.id(), u.session().id());
        refreshTokens.rotate(first.rawToken());
        assertThatThrownBy(() -> refreshTokens.rotate(first.rawToken()));

        var row = jdbc.queryForMap("select actor_id, result, target from audit_log "
                + "where action = 'REFRESH_TOKEN_REUSE' and subject_id = ?", u.id());
        assertThat(row.get("result")).isEqualTo("DENIED");
        assertThat((String) row.get("target")).startsWith("family:").doesNotContain(first.rawToken());
    }

    @Test
    void adminBootstrapRoleChangeIsAudited() {
        var admin = provisioning.loginGithubUser(1000001); // listed in PV_ADMIN_GITHUB_IDS for tests
        assertThat(admin.getRole()).isEqualTo(Role.PRIVACY_ADMIN);
        assertThat(actionsFor(admin.getId())).contains("ROLE_CHANGED");
    }

    @Test
    void theAuditLogIsAppendOnlyInTheDatabase() {
        var u = user(13004, Role.USER, null);
        jdbc.update("insert into audit_log (id, ts, actor_id, action, result) values (?, now(), ?, 'LOGOUT', 'SUCCESS')",
                UUID.randomUUID(), u.id());
        assertThatThrownBy(() -> jdbc.update("update audit_log set result = 'FAILURE' where actor_id = ?", u.id()))
                .rootCause().hasMessageContaining("append-only");
        assertThatThrownBy(() -> jdbc.update("delete from audit_log where actor_id = ?", u.id()))
                .rootCause().hasMessageContaining("append-only");
    }

    @Test
    void usersSeeOnlyTheirOwnEventsAndAdminIdentitiesStayPrivate() throws Exception {
        var a = user(13005, Role.USER, null);
        var b = user(13006, Role.USER, null);
        var admin = user(13007, Role.PRIVACY_ADMIN, null);
        mvc.perform(post("/api/v1/consents/usage_analytics").header("Authorization", b.bearer())
                .contentType(MediaType.APPLICATION_JSON).content("{\"granted\":true}"));
        mvc.perform(get("/api/v1/admin/users/" + a.id() + "/consents/history").header("Authorization", admin.bearer()))
                .andExpect(status().isOk());

        mvc.perform(get("/api/v1/activity").header("Authorization", a.bearer()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[*].action").value(hasItem("ADMIN_DATA_ACCESS")))
                .andExpect(jsonPath("$[*].action").value(not(hasItem("CONSENT_GRANTED")))) // that was B
                .andExpect(jsonPath("$[0].by").value("administrator"))
                .andExpect(jsonPath("$[0].actorId").doesNotExist());
        var content = mvc.perform(get("/api/v1/activity").header("Authorization", a.bearer()))
                .andReturn().getResponse().getContentAsString();
        assertThat(content).doesNotContain(admin.id().toString()).doesNotContain(b.id().toString());
    }

    @Test
    void adminsCanSearchTheWholeLogWithFiltersAndUsersCannot() throws Exception {
        var u = user(13008, Role.USER, null);
        var admin = user(13009, Role.PRIVACY_ADMIN, null);
        mvc.perform(post("/api/v1/consents/research_contact").header("Authorization", u.bearer())
                .contentType(MediaType.APPLICATION_JSON).content("{\"granted\":true}"));

        mvc.perform(get("/api/v1/admin/audit").param("actorId", u.id().toString()).param("action", "CONSENT_GRANTED")
                        .header("Authorization", admin.bearer()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].actorId").value(u.id().toString()))
                .andExpect(jsonPath("$[0].target").value("consent:research_contact"));
        mvc.perform(get("/api/v1/admin/audit").param("action", "NOT_AN_ACTION").header("Authorization", admin.bearer()))
                .andExpect(status().isBadRequest());
        mvc.perform(get("/api/v1/admin/audit").param("size", "5000").header("Authorization", admin.bearer()))
                .andExpect(status().isBadRequest());
        mvc.perform(get("/api/v1/admin/audit").header("Authorization", u.bearer())).andExpect(status().isForbidden());
    }

    @Test
    void auditEntriesContainNoPii() {
        provisioning.loginGithubUser(13010, new GithubProfile("audit.pii@example.com", "Audit Person"));
        assertThat(jdbc.queryForObject("select count(*) from audit_log where coalesce(target, '') ilike any "
                + "(array['%audit.pii%', '%Audit Person%'])", Integer.class)).isZero();
    }

    @Test
    void theExportContainsAuditJsonAboutTheUser() throws Exception {
        var u = user(13011, Role.USER, null);
        var admin = user(13012, Role.PRIVACY_ADMIN, null);
        sessions.markStepUp(u.session().id(), u.id());
        String body = mvc.perform(post("/api/v1/dsar").header("Authorization", u.bearer())
                        .contentType(MediaType.APPLICATION_JSON).content("{\"type\":\"EXPORT\"}"))
                .andReturn().getResponse().getContentAsString();
        String id = JsonPath.read(body, "$.id");
        mvc.perform(post("/api/v1/admin/dsar/" + id + "/start").header("Authorization", admin.bearer()));
        exports.processPending();
        byte[] zip = mvc.perform(post("/api/v1/dsar/" + id + "/export/download").header("Authorization", u.bearer()))
                .andReturn().getResponse().getContentAsByteArray();

        var auditJson = json.readTree(dev.nithish.privacyvault.support.Zips.unzip(zip).get("audit.json"));
        assertThat(auditJson.findValuesAsText("action")).contains("DSAR_CREATED", "DSAR_STARTED");
        assertThat(auditJson.toString()).doesNotContain(admin.id().toString());
    }
}
