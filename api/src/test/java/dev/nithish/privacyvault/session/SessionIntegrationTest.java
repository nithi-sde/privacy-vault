package dev.nithish.privacyvault.session;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import dev.nithish.privacyvault.auth.RefreshCookies;
import dev.nithish.privacyvault.auth.RefreshTokenService;
import dev.nithish.privacyvault.auth.UserProvisioningService;
import dev.nithish.privacyvault.auth.jwt.AccessTokenService;
import dev.nithish.privacyvault.support.IntegrationTestSupport;
import dev.nithish.privacyvault.support.MutableClock;
import jakarta.servlet.http.Cookie;
import java.time.Duration;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.test.web.servlet.MockMvc;

/** Real Redis + Postgres: FR-2.1, 2.2, 2.5 end to end, plus logout (Day 6) killing the session instantly. */
class SessionIntegrationTest extends IntegrationTestSupport {

    @Autowired MockMvc mvc;
    @Autowired UserProvisioningService provisioning;
    @Autowired SessionService sessions;
    @Autowired RefreshTokenService refreshTokens;
    @Autowired AccessTokenService accessTokens;
    @Autowired StringRedisTemplate redis;
    @Autowired MutableClock clock;

    @AfterEach
    void resetClock() {
        clock.reset();
    }

    private record Login(String bearer, String refresh, SessionInfo session) {
    }

    private Login login(long githubId) {
        var user = provisioning.loginGithubUser(githubId);
        var session = sessions.create(user.getId(), "Firefox on Linux", "203.0.113.0");
        var refresh = refreshTokens.issue(user.getId(), session.id());
        var access = accessTokens.issue(user.getId(), user.getRole(), session.id());
        return new Login("Bearer " + access.token(), refresh.rawToken(), session);
    }

    @Test
    void sessionIsStoredInRedisWithIdsOnlyAndATtl() {
        var l = login(2001);
        var hash = redis.opsForHash().entries("session:" + l.session().id());
        assertThat(hash).containsKeys("user_id", "device", "ip_trunc", "created", "last_seen", "abs_exp");
        assertThat(hash.get("ip_trunc")).isEqualTo("203.0.113.0");
        assertThat(redis.getExpire("session:" + l.session().id())).isBetween(1L, 1800L);
        assertThat(redis.opsForSet().members("user_sessions:" + l.session().userId()))
                .contains(l.session().id().toString());
    }

    @Test
    void validTokenWithLiveSessionIs200_andRevokedSessionIs401OnTheVeryNextRequest() throws Exception {
        var l = login(2002);
        mvc.perform(get("/api/v1/me").header("Authorization", l.bearer())).andExpect(status().isOk());

        sessions.end(l.session().id(), l.session().userId());

        mvc.perform(get("/api/v1/me").header("Authorization", l.bearer())).andExpect(status().isUnauthorized());
    }

    @Test
    void idleSessionIsRejectedEvenThoughTheJwtIsStillValid() throws Exception {
        var l = login(2003);
        clock.advance(Duration.ofMinutes(10));
        mvc.perform(get("/api/v1/me").header("Authorization", l.bearer())).andExpect(status().isOk());

        clock.advance(Duration.ofMinutes(31)); // JWT validity is checked with the same clock: re-issue one
        var fresh = accessTokens.issue(l.session().userId(), dev.nithish.privacyvault.auth.Role.USER, l.session().id());
        mvc.perform(get("/api/v1/me").header("Authorization", "Bearer " + fresh.token()))
                .andExpect(status().isUnauthorized());
        assertThat(redis.hasKey("session:" + l.session().id())).isFalse();
    }

    @Test
    void logoutEndsTheRedisSessionRevokesTheRefreshFamilyAndTheAccessTokenStopsWorking() throws Exception {
        var l = login(2004);
        String csrf = "csrf-" + l.session().id();

        mvc.perform(post("/api/v1/auth/logout")
                        .cookie(new Cookie(RefreshCookies.REFRESH, l.refresh()), new Cookie(RefreshCookies.CSRF, csrf))
                        .header(RefreshCookies.CSRF_HEADER, csrf))
                .andExpect(status().isNoContent());

        assertThat(redis.hasKey("session:" + l.session().id())).isFalse();
        mvc.perform(get("/api/v1/me").header("Authorization", l.bearer())).andExpect(status().isUnauthorized());
        mvc.perform(post("/api/v1/auth/refresh")
                        .cookie(new Cookie(RefreshCookies.REFRESH, l.refresh()), new Cookie(RefreshCookies.CSRF, csrf))
                        .header(RefreshCookies.CSRF_HEADER, csrf))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void refreshWorksWhileTheSessionLivesAndFailsOnceItIsGone() throws Exception {
        var l = login(2005);
        String csrf = "csrf-2005";
        mvc.perform(post("/api/v1/auth/refresh")
                        .cookie(new Cookie(RefreshCookies.REFRESH, l.refresh()), new Cookie(RefreshCookies.CSRF, csrf))
                        .header(RefreshCookies.CSRF_HEADER, csrf))
                .andExpect(status().isOk());

        var l2 = login(2006);
        sessions.end(l2.session().id(), l2.session().userId());
        mvc.perform(post("/api/v1/auth/refresh")
                        .cookie(new Cookie(RefreshCookies.REFRESH, l2.refresh()), new Cookie(RefreshCookies.CSRF, csrf))
                        .header(RefreshCookies.CSRF_HEADER, csrf))
                .andExpect(status().isUnauthorized());
    }
}
