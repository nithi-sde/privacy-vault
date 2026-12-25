package dev.nithish.privacyvault.ratelimit;

import static org.assertj.core.api.Assertions.assertThat;

import dev.nithish.privacyvault.support.LocalRateLimiter;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

/** FR-3.1, 3.2 (login), 3.3 without Redis. */
class RateLimitFilterTest {

    final RateLimitFilter filter = new RateLimitFilter(new LocalRateLimiter(), new RateLimitPolicy(100, 10, 20, 3));

    private MockHttpServletResponse call(String ip, String path) throws Exception {
        var req = new MockHttpServletRequest("GET", path);
        req.setRemoteAddr(ip);
        var res = new MockHttpServletResponse();
        filter.doFilter(req, res, new MockFilterChain());
        return res;
    }

    @Test
    void the101stRequestPerMinuteFromOneIpIs429WithRetryAfter() throws Exception {
        for (int i = 0; i < 100; i++) {
            assertThat(call("203.0.113.5", "/api/v1/me").getStatus()).as("request %d", i + 1).isEqualTo(200);
        }
        var res = call("203.0.113.5", "/api/v1/me");

        assertThat(res.getStatus()).isEqualTo(429);
        assertThat(Long.parseLong(res.getHeader("Retry-After"))).isBetween(1L, 60L);
        assertThat(res.getContentType()).isEqualTo("application/problem+json");
        assertThat(res.getContentAsString()).contains("\"status\":429");
        // another client is unaffected
        assertThat(call("203.0.113.6", "/api/v1/me").getStatus()).isEqualTo(200);
    }

    @Test
    void loginIsLimitedTo10PerMinutePerIp() throws Exception {
        for (int i = 0; i < 10; i++) {
            assertThat(call("198.51.100.1", "/oauth2/authorization/github").getStatus()).isEqualTo(200);
        }
        assertThat(call("198.51.100.1", "/oauth2/authorization/github").getStatus()).isEqualTo(429);
        assertThat(call("198.51.100.1", "/api/v1/me").getStatus()).isEqualTo(200); // only the login bucket is empty
    }

    @Test
    void healthChecksAreNotCounted() throws Exception {
        for (int i = 0; i < 150; i++) {
            assertThat(call("10.0.0.1", "/actuator/health").getStatus()).isEqualTo(200);
        }
        assertThat(call("10.0.0.1", "/api/v1/me").getStatus()).isEqualTo(200);
    }

    @Test
    void bucketKeysNeverContainTheRawIp() {
        assertThat(RateLimitKeys.ip("203.0.113.5")).startsWith("ip:").doesNotContain("203.0.113");
    }
}
