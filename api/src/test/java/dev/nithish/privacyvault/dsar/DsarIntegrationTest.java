package dev.nithish.privacyvault.dsar;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.hasSize;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.jayway.jsonpath.JsonPath;
import dev.nithish.privacyvault.auth.RefreshCookies;
import dev.nithish.privacyvault.auth.RefreshTokenService;
import dev.nithish.privacyvault.auth.Role;
import dev.nithish.privacyvault.auth.UserProvisioningService;
import dev.nithish.privacyvault.auth.jwt.AccessTokenService;
import dev.nithish.privacyvault.session.SessionInfo;
import dev.nithish.privacyvault.session.SessionService;
import dev.nithish.privacyvault.support.IntegrationTestSupport;
import dev.nithish.privacyvault.support.MutableClock;
import jakarta.servlet.http.Cookie;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

/** FR-6.1, 6.2, 6.3, 6.6, FR-3.2 (DSAR limit), FR-9.2 queue; real Postgres + Redis. */
class DsarIntegrationTest extends IntegrationTestSupport {

    @Autowired MockMvc mvc;
    @Autowired UserProvisioningService provisioning;
    @Autowired SessionService sessions;
    @Autowired AccessTokenService accessTokens;
    @Autowired RefreshTokenService refreshTokens;
    @Autowired MutableClock clock;

    @AfterEach
    void resetClock() {
        clock.reset();
    }

    record U(UUID id, SessionInfo session, String bearer) {
    }

    U user(long githubId, Role role) {
        var u = provisioning.loginGithubUser(githubId);
        var s = sessions.create(u.getId(), "d", "ip");
        return new U(u.getId(), s, "Bearer " + accessTokens.issue(u.getId(), role, s.id()).token());
    }

    org.springframework.test.web.servlet.ResultActions create(U u, String type) throws Exception {
        return mvc.perform(post("/api/v1/dsar").header("Authorization", u.bearer())
                .contentType(MediaType.APPLICATION_JSON).content("{\"type\":\"" + type + "\"}"));
    }

    String createStepped(U u, String type) throws Exception {
        sessions.markStepUp(u.session().id(), u.id());
        var body = create(u, type).andExpect(status().isCreated()).andReturn().getResponse().getContentAsString();
        return JsonPath.read(body, "$.id");
    }

    @Test
    void withoutARecentGithubReLoginTheRequestIsRefusedWithAStepUpProblem() throws Exception {
        var u = user(9001, Role.USER);
        create(u, "EXPORT").andExpect(status().isForbidden())
                .andExpect(jsonPath("$.type").value(StepUpRequiredException.PROBLEM_TYPE));

        sessions.markStepUp(u.session().id(), u.id());
        clock.advance(Duration.ofMinutes(6)); // older than 5 minutes
        var fresh = "Bearer " + accessTokens.issue(u.id(), Role.USER, u.session().id()).token();
        mvc.perform(post("/api/v1/dsar").header("Authorization", fresh)
                        .contentType(MediaType.APPLICATION_JSON).content("{\"type\":\"EXPORT\"}"))
                .andExpect(status().isForbidden());
    }

    @Test
    void steppedUpRequestIsVerifiedWithA30DayDueDateAndTheStepUpIsConsumed() throws Exception {
        var u = user(9002, Role.USER);
        sessions.markStepUp(u.session().id(), u.id());

        var body = create(u, "DELETION").andExpect(status().isCreated())
                .andExpect(jsonPath("$.status").value("VERIFIED"))
                .andReturn().getResponse().getContentAsString();
        Instant received = Instant.parse(JsonPath.read(body, "$.receivedAt"));
        assertThat(Instant.parse(JsonPath.<String>read(body, "$.dueAt"))).isEqualTo(received.plus(Duration.ofDays(30)));
        assertThat(Instant.parse(JsonPath.<String>read(body, "$.executeAfter")))
                .isEqualTo(received.plus(Duration.ofDays(7)));

        create(u, "EXPORT").andExpect(status().isForbidden()); // one re-login, one request
    }

    @Test
    void aSecondOpenRequestOfTheSameTypeIs409() throws Exception {
        var u = user(9003, Role.USER);
        createStepped(u, "EXPORT");
        sessions.markStepUp(u.session().id(), u.id());
        create(u, "EXPORT").andExpect(status().isConflict());
    }

    @Test
    void theFourthRequestInADayIs429() throws Exception {
        var u = user(9004, Role.USER);
        for (int i = 0; i < 3; i++) {
            String id = createStepped(u, "EXPORT");
            mvc.perform(post("/api/v1/dsar/" + id + "/cancel").header("Authorization", u.bearer()))
                    .andExpect(status().isOk()).andExpect(jsonPath("$.status").value("CANCELLED"));
        }
        sessions.markStepUp(u.session().id(), u.id());
        create(u, "EXPORT").andExpect(status().isTooManyRequests()).andExpect(header().exists("Retry-After"));
    }

    @Test
    void userACannotSeeOrCancelUserBsRequests() throws Exception {
        var a = user(9005, Role.USER);
        var b = user(9006, Role.USER);
        String bRequest = createStepped(b, "DELETION");

        mvc.perform(get("/api/v1/dsar").header("Authorization", a.bearer())).andExpect(jsonPath("$", hasSize(0)));
        mvc.perform(get("/api/v1/dsar/" + bRequest).header("Authorization", a.bearer()))
                .andExpect(status().isNotFound());
        mvc.perform(post("/api/v1/dsar/" + bRequest + "/cancel").header("Authorization", a.bearer()))
                .andExpect(status().isNotFound());
        mvc.perform(get("/api/v1/dsar/" + bRequest).header("Authorization", b.bearer()))
                .andExpect(jsonPath("$.status").value("VERIFIED")); // untouched
    }

    @Test
    void adminQueueStartAndRejectWithAReasonTheUserCanSee() throws Exception {
        var u = user(9007, Role.USER);
        var admin = user(9008, Role.PRIVACY_ADMIN);
        String export = createStepped(u, "EXPORT");
        String deletion = createStepped(u, "DELETION");

        mvc.perform(get("/api/v1/admin/dsar").header("Authorization", admin.bearer()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[?(@.id == '" + export + "')].deadline").value("OK"))
                .andExpect(jsonPath("$[?(@.id == '" + export + "')].daysLeft").value(29));
        mvc.perform(get("/api/v1/admin/dsar").header("Authorization", u.bearer())).andExpect(status().isForbidden());

        mvc.perform(post("/api/v1/admin/dsar/" + export + "/start").header("Authorization", admin.bearer()))
                .andExpect(status().isOk()).andExpect(jsonPath("$.status").value("IN_PROGRESS"));
        mvc.perform(post("/api/v1/admin/dsar/" + deletion + "/start").header("Authorization", admin.bearer()))
                .andExpect(status().isConflict()); // deletions run after the grace period, not on demand

        mvc.perform(post("/api/v1/admin/dsar/" + deletion + "/reject").header("Authorization", admin.bearer())
                        .contentType(MediaType.APPLICATION_JSON).content("{\"reason\":\"  \"}"))
                .andExpect(status().isBadRequest()); // FR-6.6: a reason is mandatory
        mvc.perform(post("/api/v1/admin/dsar/" + deletion + "/reject").header("Authorization", admin.bearer())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"reason\":\"Retention obligation: invoices must be kept 7 years.\"}"))
                .andExpect(status().isOk());

        mvc.perform(get("/api/v1/dsar/" + deletion).header("Authorization", u.bearer()))
                .andExpect(jsonPath("$.status").value("REJECTED"))
                .andExpect(jsonPath("$.reason").value("Retention obligation: invoices must be kept 7 years."));
    }

    @Test
    void stepUpStartsWithTheRefreshCookieAndSendsTheBrowserThroughGithub() throws Exception {
        var u = user(9009, Role.USER);
        String token = refreshTokens.issue(u.id(), u.session().id()).rawToken();

        var res = mvc.perform(get("/api/v1/auth/step-up").cookie(new Cookie(RefreshCookies.REFRESH, token)))
                .andExpect(status().isFound()).andReturn();
        assertThat(res.getResponse().getRedirectedUrl()).isEqualTo("/oauth2/authorization/github");
        assertThat(res.getRequest().getSession().getAttribute("pv.stepup.session"))
                .isEqualTo(u.session().id().toString());

        mvc.perform(get("/api/v1/auth/step-up").cookie(new Cookie(RefreshCookies.REFRESH, "x".repeat(43))))
                .andExpect(status().isFound())
                .andExpect(header().string("Location", org.hamcrest.Matchers.endsWith("/?error=stepup_failed")));
    }
}
