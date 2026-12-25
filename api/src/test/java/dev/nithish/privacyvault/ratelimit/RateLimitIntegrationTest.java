package dev.nithish.privacyvault.ratelimit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import dev.nithish.privacyvault.auth.RefreshCookies;
import dev.nithish.privacyvault.auth.RefreshTokenService;
import dev.nithish.privacyvault.auth.UserProvisioningService;
import dev.nithish.privacyvault.session.SessionService;
import dev.nithish.privacyvault.support.IntegrationTestSupport;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

/** Acceptance criterion "101 req/min from one IP -> 429 + Retry-After", with buckets in real Redis. */
@TestPropertySource(properties = {"pv.ratelimit.global-per-minute=100", "pv.ratelimit.login-per-minute=10"})
class RateLimitIntegrationTest extends IntegrationTestSupport {

    @Autowired MockMvc mvc;
    @Autowired StringRedisTemplate redis;
    @Autowired UserProvisioningService provisioning;
    @Autowired SessionService sessions;
    @Autowired RefreshTokenService refreshTokens;

    private static RequestPostProcessor from(String ip) {
        return r -> {
            r.setRemoteAddr(ip);
            return r;
        };
    }

    @Test
    void the101stRequestIs429WithRetryAfterAndBucketStateIsInRedis() throws Exception {
        for (int i = 0; i < 100; i++) {
            int status = mvc.perform(get("/api/v1/me").with(from("192.0.2.10"))).andReturn().getResponse().getStatus();
            assertThat(status).as("request %d", i + 1).isNotEqualTo(429);
        }
        var res = mvc.perform(get("/api/v1/me").with(from("192.0.2.10"))).andReturn().getResponse();

        assertThat(res.getStatus()).isEqualTo(429);
        assertThat(res.getHeader("Retry-After")).isNotNull();
        assertThat(redis.keys("rl:global:*")).isNotEmpty().noneMatch(k -> k.contains("192.0.2"));
    }

    @Test
    void the11thLoginStartPerMinuteIs429() throws Exception {
        for (int i = 0; i < 10; i++) {
            assertThat(mvc.perform(get("/oauth2/authorization/github").with(from("192.0.2.20")))
                    .andReturn().getResponse().getStatus()).isEqualTo(302);
        }
        assertThat(mvc.perform(get("/oauth2/authorization/github").with(from("192.0.2.20")))
                .andReturn().getResponse().getStatus()).isEqualTo(429);
    }

    @Test
    void the21stRefreshPerMinuteOfOneSessionIs429() throws Exception {
        var user = provisioning.loginGithubUser(4001);
        var session = sessions.create(user.getId(), "d", "ip");
        String token = refreshTokens.issue(user.getId(), session.id()).rawToken();
        for (int i = 0; i < 20; i++) {
            var res = mvc.perform(post("/api/v1/auth/refresh").with(from("192.0.2.30"))
                            .cookie(new Cookie(RefreshCookies.REFRESH, token), new Cookie(RefreshCookies.CSRF, "c"))
                            .header(RefreshCookies.CSRF_HEADER, "c"))
                    .andReturn().getResponse();
            assertThat(res.getStatus()).as("refresh %d", i + 1).isEqualTo(200);
            token = res.getCookie(RefreshCookies.REFRESH).getValue(); // rotated every time
        }
        var res = mvc.perform(post("/api/v1/auth/refresh").with(from("192.0.2.30"))
                        .cookie(new Cookie(RefreshCookies.REFRESH, token), new Cookie(RefreshCookies.CSRF, "c"))
                        .header(RefreshCookies.CSRF_HEADER, "c"))
                .andReturn().getResponse();
        assertThat(res.getStatus()).isEqualTo(429);
        assertThat(res.getHeader("Retry-After")).isNotNull();
    }
}
