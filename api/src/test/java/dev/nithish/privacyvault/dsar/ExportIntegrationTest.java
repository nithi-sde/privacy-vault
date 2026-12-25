package dev.nithish.privacyvault.dsar;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.jayway.jsonpath.JsonPath;
import dev.nithish.privacyvault.auth.Role;
import dev.nithish.privacyvault.auth.UserProvisioningService;
import dev.nithish.privacyvault.auth.UserProvisioningService.GithubProfile;
import dev.nithish.privacyvault.auth.jwt.AccessTokenService;
import dev.nithish.privacyvault.consent.ConsentService;
import dev.nithish.privacyvault.consent.ConsentSource;
import dev.nithish.privacyvault.session.SessionInfo;
import dev.nithish.privacyvault.session.SessionService;
import dev.nithish.privacyvault.support.IntegrationTestSupport;
import dev.nithish.privacyvault.support.MutableClock;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import java.util.zip.ZipInputStream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;

/** FR-6.4 end to end: request -> admin start -> job builds encrypted ZIP -> one download within 24 h. */
class ExportIntegrationTest extends IntegrationTestSupport {

    @Autowired MockMvc mvc;
    @Autowired UserProvisioningService provisioning;
    @Autowired SessionService sessions;
    @Autowired AccessTokenService accessTokens;
    @Autowired ConsentService consents;
    @Autowired ExportService exports;
    @Autowired JdbcTemplate jdbc;
    @Autowired ObjectMapper json;
    @Autowired MutableClock clock;

    @AfterEach
    void resetClock() {
        clock.reset();
    }

    record U(UUID id, SessionInfo session, String bearer) {
    }

    U user(long githubId, Role role, GithubProfile profile) {
        var u = provisioning.loginGithubUser(githubId, profile);
        var s = sessions.create(u.getId(), "Firefox on Linux", "203.0.113.0");
        return new U(u.getId(), s, "Bearer " + accessTokens.issue(u.getId(), role, s.id()).token());
    }

    String readyExport(U u, U admin) throws Exception {
        sessions.markStepUp(u.session().id(), u.id());
        String body = mvc.perform(post("/api/v1/dsar").header("Authorization", u.bearer())
                        .contentType(MediaType.APPLICATION_JSON).content("{\"type\":\"EXPORT\"}"))
                .andExpect(status().isCreated()).andReturn().getResponse().getContentAsString();
        String id = JsonPath.read(body, "$.id");
        mvc.perform(post("/api/v1/admin/dsar/" + id + "/start").header("Authorization", admin.bearer()))
                .andExpect(status().isOk());
        assertThat(exports.processPending()).isGreaterThanOrEqualTo(1);
        return id;
    }

    static Map<String, byte[]> unzip(byte[] zip) throws Exception {
        Map<String, byte[]> out = new HashMap<>();
        try (var in = new ZipInputStream(new ByteArrayInputStream(zip))) {
            for (var e = in.getNextEntry(); e != null; e = in.getNextEntry()) {
                out.put(e.getName(), in.readAllBytes());
            }
        }
        return out;
    }

    @Test
    void exportIsBuiltEncryptedDownloadableOnceAndContainsTheUsersData() throws Exception {
        var u = user(10001, Role.USER, new GithubProfile("export.me@example.com", "Export Me"));
        var admin = user(10002, Role.PRIVACY_ADMIN, null);
        consents.record(u.id(), "product_updates", true, ConsentSource.WEB);
        consents.record(u.id(), "product_updates", false, ConsentSource.WEB);
        String id = readyExport(u, admin);

        // At rest: encrypted, no ZIP magic bytes, no plaintext.
        byte[] stored = jdbc.queryForObject("select content_enc from export_files where request_id = ?",
                byte[].class, UUID.fromString(id));
        assertThat(stored).isNotEmpty();
        assertThat(new String(stored, StandardCharsets.ISO_8859_1)).doesNotContain("PK\u0003\u0004")
                .doesNotContain("export.me@example.com");

        mvc.perform(get("/api/v1/dsar/" + id).header("Authorization", u.bearer()))
                .andExpect(jsonPath("$.status").value("COMPLETED"))
                .andExpect(jsonPath("$.downloadAvailable").value(true));

        var res = mvc.perform(post("/api/v1/dsar/" + id + "/export/download").header("Authorization", u.bearer()))
                .andExpect(status().isOk())
                .andExpect(header().string("Content-Type", "application/zip"))
                .andExpect(header().string("Cache-Control", org.hamcrest.Matchers.containsString("no-store")))
                .andExpect(header().string("Content-Disposition",
                        org.hamcrest.Matchers.startsWith("attachment; filename=\"privacyvault-export-")))
                .andReturn().getResponse();

        Map<String, byte[]> files = unzip(res.getContentAsByteArray());
        assertThat(files).containsKeys("README.txt", "profile.json", "consents.json", "sessions.json",
                "requests.json");
        JsonNode profile = json.readTree(files.get("profile.json"));
        assertThat(profile.get("email").asText()).isEqualTo("export.me@example.com");
        assertThat(profile.get("name").asText()).isEqualTo("Export Me");
        assertThat(json.readTree(files.get("consents.json"))).hasSize(2);
        assertThat(json.readTree(files.get("sessions.json")).get(0).get("ipTruncated").asText())
                .isEqualTo("203.0.113.0");
        assertThat(json.readTree(files.get("requests.json")).get(0).get("type").asText()).isEqualTo("EXPORT");

        // One-time: second download is 410 and the content is wiped from the database.
        mvc.perform(post("/api/v1/dsar/" + id + "/export/download").header("Authorization", u.bearer()))
                .andExpect(status().isGone());
        assertThat(jdbc.queryForObject("select content_enc is null from export_files where request_id = ?",
                Boolean.class, UUID.fromString(id))).isTrue();
    }

    @Test
    void exportExpiresAfter24Hours() throws Exception {
        var u = user(10003, Role.USER, null);
        var admin = user(10004, Role.PRIVACY_ADMIN, null);
        String id = readyExport(u, admin);

        clock.advance(Duration.ofHours(24).plusMinutes(1));
        // The jump also idles out the old session (30 min), so sign in again: the 410 must come from the export.
        var s2 = sessions.create(u.id(), "d", "ip");
        var fresh = "Bearer " + accessTokens.issue(u.id(), Role.USER, s2.id()).token();

        mvc.perform(get("/api/v1/dsar/" + id).header("Authorization", fresh))
                .andExpect(jsonPath("$.downloadAvailable").value(false));
        mvc.perform(post("/api/v1/dsar/" + id + "/export/download").header("Authorization", fresh))
                .andExpect(status().isGone());
    }

    @Test
    void anotherUserCannotDownloadSomeoneElsesExport() throws Exception {
        var u = user(10005, Role.USER, new GithubProfile("victim@example.com", null));
        var other = user(10006, Role.USER, null);
        var admin = user(10007, Role.PRIVACY_ADMIN, null);
        String id = readyExport(u, admin);

        mvc.perform(post("/api/v1/dsar/" + id + "/export/download").header("Authorization", other.bearer()))
                .andExpect(status().isNotFound());
        mvc.perform(post("/api/v1/dsar/" + id + "/export/download").header("Authorization", admin.bearer()))
                .andExpect(status().isNotFound()); // admins process requests, they do not read the export
        mvc.perform(post("/api/v1/dsar/" + id + "/export/download").header("Authorization", u.bearer()))
                .andExpect(status().isOk()); // still available to the owner
    }
}
