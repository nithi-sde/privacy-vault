package dev.nithish.privacyvault.session;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.hasSize;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import dev.nithish.privacyvault.auth.UserProvisioningService;
import dev.nithish.privacyvault.auth.jwt.AccessTokenService;
import dev.nithish.privacyvault.support.IntegrationTestSupport;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.web.servlet.MockMvc;

/** FR-2.3, FR-2.4 over HTTP with real Redis, including the user-A-vs-user-B check (security rule 7). */
class SessionApiIntegrationTest extends IntegrationTestSupport {

    @Autowired MockMvc mvc;
    @Autowired UserProvisioningService provisioning;
    @Autowired SessionService sessions;
    @Autowired AccessTokenService accessTokens;

    private record Login(String bearer, SessionInfo session) {
    }

    private Login login(long githubId) {
        var user = provisioning.loginGithubUser(githubId);
        var session = sessions.create(user.getId(), "Chrome on macOS", "198.51.100.0");
        return new Login("Bearer " + accessTokens.issue(user.getId(), user.getRole(), session.id()).token(), session);
    }

    @Test
    void listShowsOwnSessionsAndMarksTheCurrentOne() throws Exception {
        var phone = login(3001);
        var laptop = new Login(null, sessions.create(phone.session().userId(), "Firefox on Linux", "203.0.113.0"));

        mvc.perform(get("/api/v1/sessions").header("Authorization", phone.bearer()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(2)))
                .andExpect(jsonPath("$[?(@.id == '" + phone.session().id() + "')].current").value(true))
                .andExpect(jsonPath("$[?(@.id == '" + laptop.session().id() + "')].current").value(false))
                .andExpect(jsonPath("$[0].userId").doesNotExist());
    }

    @Test
    void revokingAnotherDeviceLogsItOutImmediately() throws Exception {
        var a = login(3002);
        var b = sessions.create(a.session().userId(), "Other", "203.0.113.0");
        var bBearer = "Bearer " + accessTokens.issue(a.session().userId(), dev.nithish.privacyvault.auth.Role.USER,
                b.id()).token();

        mvc.perform(delete("/api/v1/sessions/" + b.id()).header("Authorization", a.bearer()))
                .andExpect(status().isNoContent());
        mvc.perform(get("/api/v1/me").header("Authorization", bBearer)).andExpect(status().isUnauthorized());
        mvc.perform(get("/api/v1/me").header("Authorization", a.bearer())).andExpect(status().isOk());
    }

    @Test
    void userACannotSeeOrRevokeUserBsSessions() throws Exception {
        var a = login(3003);
        var b = login(3004);

        mvc.perform(get("/api/v1/sessions").header("Authorization", a.bearer()))
                .andExpect(jsonPath("$[*].id").value(org.hamcrest.Matchers.not(
                        org.hamcrest.Matchers.hasItem(b.session().id().toString()))));
        mvc.perform(delete("/api/v1/sessions/" + b.session().id()).header("Authorization", a.bearer()))
                .andExpect(status().isNotFound()); // same answer as a non-existent id: nothing to probe
        mvc.perform(get("/api/v1/me").header("Authorization", b.bearer())).andExpect(status().isOk());
    }

    @Test
    void logoutAllDevicesInOneRequest() throws Exception {
        var a = login(3005);
        sessions.create(a.session().userId(), "Second", "ip");
        sessions.create(a.session().userId(), "Third", "ip");

        mvc.perform(delete("/api/v1/sessions").header("Authorization", a.bearer())).andExpect(status().isNoContent());

        assertThat(sessions.list(a.session().userId())).isEmpty();
        mvc.perform(get("/api/v1/me").header("Authorization", a.bearer())).andExpect(status().isUnauthorized());
    }

    @Test
    void sixthLoginRevokesTheOldest() {
        var first = login(3006);
        for (int i = 0; i < 5; i++) {
            sessions.create(first.session().userId(), "d" + i, "ip");
        }
        assertThat(sessions.list(first.session().userId())).hasSize(5)
                .extracting(SessionInfo::id).doesNotContain(first.session().id());
    }
}
