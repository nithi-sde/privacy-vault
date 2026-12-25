package dev.nithish.privacyvault.support;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import dev.nithish.privacyvault.session.SessionInfo;
import dev.nithish.privacyvault.session.SessionService;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;

/**
 * Beans the security filter chain needs in @WebMvcTest slices. The session check accepts every (sid, sub)
 * here because these slices test token verification and authorization rules; the session check itself is
 * covered by SessionServiceTest and the Redis-backed integration tests.
 */
@TestConfiguration
public class SliceTestSupport {

    @Bean
    dev.nithish.privacyvault.audit.AuditService auditService() {
        return mock(dev.nithish.privacyvault.audit.AuditService.class);
    }

    @Bean
    dev.nithish.privacyvault.auth.GithubEmailClient githubEmailClient() {
        return mock(dev.nithish.privacyvault.auth.GithubEmailClient.class);
    }

    @Bean
    dev.nithish.privacyvault.ratelimit.RateLimiter rateLimiter() {
        return (limit, key) -> dev.nithish.privacyvault.ratelimit.RateLimiter.Decision.ALLOW;
    }

    @Bean
    dev.nithish.privacyvault.ratelimit.RateLimitPolicy rateLimitPolicy() {
        return new dev.nithish.privacyvault.ratelimit.RateLimitPolicy(100, 10, 20, 3);
    }

    @Bean
    SessionService sessionService() {
        SessionService sessions = mock(SessionService.class);
        when(sessions.validate(any(), any())).thenAnswer(inv -> {
            UUID sid = inv.getArgument(0);
            UUID sub = inv.getArgument(1);
            Instant now = Instant.now();
            return Optional.of(new SessionInfo(sid, sub, "Test", "127.0.0.0", now, now, now.plusSeconds(3600), null));
        });
        return sessions;
    }
}
