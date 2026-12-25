package dev.nithish.privacyvault.crypto;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import dev.nithish.privacyvault.auth.Role;
import dev.nithish.privacyvault.auth.UserProvisioningService;
import dev.nithish.privacyvault.auth.UserProvisioningService.GithubProfile;
import dev.nithish.privacyvault.auth.UserRepository;
import dev.nithish.privacyvault.auth.jwt.AccessTokenService;
import dev.nithish.privacyvault.session.SessionService;
import dev.nithish.privacyvault.support.IntegrationTestSupport;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;

/** Acceptance criterion "DB shows only ciphertext for email/name" + FR-5.3 lookup + FR-5.4 no PII in logs. */
class PiiIntegrationTest extends IntegrationTestSupport {

    static final String EMAIL = "alice.pii@example.com";
    static final String NAME = "Alice Piitester";

    @Autowired UserProvisioningService provisioning;
    @Autowired UserRepository users;
    @Autowired JdbcTemplate jdbc;
    @Autowired EmailHmac emailHmac;
    @Autowired DataKeyService keys;
    @Autowired MockMvc mvc;
    @Autowired SessionService sessions;
    @Autowired AccessTokenService accessTokens;

    @Test
    void databaseHoldsOnlyCiphertextAndAnHmacAndTheEntityReadsPlaintext() {
        var user = provisioning.loginGithubUser(6001, new GithubProfile(EMAIL, NAME));

        Map<String, Object> row = jdbc.queryForMap("select email_enc, name_enc, email_hmac from users where id = ?",
                user.getId());
        assertThat((String) row.get("email_enc")).startsWith("v1:" + user.getId() + ":").doesNotContain("alice");
        assertThat((String) row.get("name_enc")).startsWith("v1:").doesNotContain("Alice");
        assertThat(row.get("email_hmac")).isEqualTo(emailHmac.ofEmail(EMAIL));
        assertThat(row.toString()).doesNotContain(EMAIL).doesNotContain(NAME);

        var loaded = users.findById(user.getId()).orElseThrow();
        assertThat(loaded.getEmail().value()).isEqualTo(EMAIL);
        assertThat(loaded.getName().value()).isEqualTo(NAME);
    }

    @Test
    void anUnchangedProfileIsNotRewrittenOnEveryLogin() {
        var user = provisioning.loginGithubUser(6002, new GithubProfile("same@example.com", "Same"));
        String before = jdbc.queryForObject("select email_enc from users where id = ?", String.class, user.getId());
        provisioning.loginGithubUser(6002, new GithubProfile("same@example.com", "Same"));
        assertThat(jdbc.queryForObject("select email_enc from users where id = ?", String.class, user.getId()))
                .isEqualTo(before);
    }

    @Test
    void lookupByEmailUsesTheHmacCaseInsensitively() {
        var user = provisioning.loginGithubUser(6003, new GithubProfile("Lookup.Me@Example.com", null));
        assertThat(users.findByEmailHmac(emailHmac.ofEmail("lookup.me@example.com"))).get()
                .extracting(u -> u.getId()).isEqualTo(user.getId());
    }

    @Test
    void adminLookupEndpointFindsByEmailAndPlainUsersAreForbidden() throws Exception {
        var subject = provisioning.loginGithubUser(6004, new GithubProfile("subject@example.com", null));
        var admin = provisioning.loginGithubUser(6005);
        var userBearer = "Bearer " + accessTokens.issue(admin.getId(), Role.USER,
                sessions.create(admin.getId(), "d", "ip").id()).token();
        var adminBearer = "Bearer " + accessTokens.issue(admin.getId(), Role.PRIVACY_ADMIN,
                sessions.create(admin.getId(), "d", "ip").id()).token();
        String body = "{\"email\":\"SUBJECT@example.com\"}";

        mvc.perform(post("/api/v1/admin/users/lookup").header("Authorization", adminBearer)
                        .contentType(MediaType.APPLICATION_JSON).content(body))
                .andExpect(status().isOk()).andExpect(jsonPath("$.id").value(subject.getId().toString()))
                .andExpect(jsonPath("$.email").doesNotExist());
        mvc.perform(post("/api/v1/admin/users/lookup").header("Authorization", userBearer)
                        .contentType(MediaType.APPLICATION_JSON).content(body))
                .andExpect(status().isForbidden());
        mvc.perform(post("/api/v1/admin/users/lookup").header("Authorization", adminBearer)
                        .contentType(MediaType.APPLICATION_JSON).content("{\"email\":\"not-an-email\"}"))
                .andExpect(status().isBadRequest());
    }

    @Test
    void profileEndpointReturnsTheCallersOwnDecryptedProfileOnly() throws Exception {
        var a = provisioning.loginGithubUser(6006, new GithubProfile("a.profile@example.com", "A Person"));
        provisioning.loginGithubUser(6007, new GithubProfile("b.profile@example.com", "B Person"));
        var bearer = "Bearer " + accessTokens.issue(a.getId(), Role.USER,
                sessions.create(a.getId(), "d", "ip").id()).token();

        mvc.perform(get("/api/v1/profile").header("Authorization", bearer))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email").value("a.profile@example.com"))
                .andExpect(jsonPath("$.name").value("A Person"));
    }

    @Test
    void afterShreddingTheProfileReadsAsGoneInsteadOfCrashing() {
        var user = provisioning.loginGithubUser(6008, new GithubProfile("gone@example.com", "Gone"));
        keys.shred(user.getId());

        var loaded = users.findById(user.getId()).orElseThrow();
        assertThat(loaded.getEmail().isShredded()).isTrue();
        assertThat(loaded.getName().isShredded()).isTrue();
    }

    @Test
    void loginAndProfileReadsLogNoPii() {
        var appender = new ListAppender<ILoggingEvent>();
        appender.start();
        var root = (Logger) LoggerFactory.getLogger(org.slf4j.Logger.ROOT_LOGGER_NAME);
        root.addAppender(appender);
        try {
            var user = provisioning.loginGithubUser(6009, new GithubProfile("logcheck@example.com", "Log Checker"));
            users.findById(user.getId()).orElseThrow().getEmail();
        } finally {
            root.detachAppender(appender);
        }
        assertThat(appender.list).allSatisfy(e -> assertThat(e.getFormattedMessage())
                .doesNotContain("logcheck@example.com").doesNotContain("Log Checker"));
    }

    @Test
    void piiValueIsMaskedWhenPrinted() {
        assertThat(new PiiValue(java.util.UUID.randomUUID(), "secret@example.com").toString())
                .isEqualTo("PiiValue[***]");
    }
}
