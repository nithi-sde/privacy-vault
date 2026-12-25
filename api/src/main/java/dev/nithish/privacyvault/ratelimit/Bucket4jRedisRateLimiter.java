package dev.nithish.privacyvault.ratelimit;

import io.github.bucket4j.BucketConfiguration;
import io.github.bucket4j.distributed.proxy.ProxyManager;
import java.util.concurrent.TimeUnit;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Bucket4j buckets stored in Redis with compare-and-swap, so limits hold across instances and restarts.
 * Keys expire once a bucket would be full again, so Redis holds no stale state.
 *
 * Fail-open on purpose: if Redis is unreachable the request is allowed and an error is logged. Rate limiting
 * protects availability; turning a Redis outage into a full outage would defeat that. Authenticated requests
 * still fail closed in the session check (503), so this does not open any data.
 */
public class Bucket4jRedisRateLimiter implements RateLimiter {

    private static final Logger log = LoggerFactory.getLogger(Bucket4jRedisRateLimiter.class);

    private final ProxyManager<String> buckets;

    public Bucket4jRedisRateLimiter(ProxyManager<String> buckets) {
        this.buckets = buckets;
    }

    @Override
    public Decision tryConsume(Limit limit, String key) {
        try {
            var config = BucketConfiguration.builder()
                    .addLimit(b -> b.capacity(limit.capacity()).refillGreedy(limit.capacity(), limit.period()))
                    .build();
            var probe = buckets.builder().build("rl:" + limit.scope() + ":" + key, () -> config)
                    .tryConsumeAndReturnRemaining(1);
            if (probe.isConsumed()) {
                return Decision.ALLOW;
            }
            long seconds = Math.max(1, TimeUnit.NANOSECONDS.toSeconds(probe.getNanosToWaitForRefill() + 999_999_999L));
            return new Decision(false, seconds);
        } catch (RuntimeException e) {
            log.error("Rate limiter unavailable, allowing request (scope={})", limit.scope(), e);
            return Decision.ALLOW;
        }
    }
}
