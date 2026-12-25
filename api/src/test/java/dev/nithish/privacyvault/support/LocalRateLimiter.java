package dev.nithish.privacyvault.support;

import dev.nithish.privacyvault.ratelimit.RateLimiter;
import io.github.bucket4j.Bucket;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;

/** Same Bucket4j semantics as production, in memory. */
public class LocalRateLimiter implements RateLimiter {

    private final Map<String, Bucket> buckets = new ConcurrentHashMap<>();

    @Override
    public Decision tryConsume(Limit limit, String key) {
        Bucket bucket = buckets.computeIfAbsent(limit.scope() + ":" + key, k -> Bucket.builder()
                .addLimit(b -> b.capacity(limit.capacity()).refillGreedy(limit.capacity(), limit.period()))
                .build());
        var probe = bucket.tryConsumeAndReturnRemaining(1);
        return probe.isConsumed() ? Decision.ALLOW
                : new Decision(false, Math.max(1, TimeUnit.NANOSECONDS.toSeconds(probe.getNanosToWaitForRefill())));
    }
}
