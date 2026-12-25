package dev.nithish.privacyvault.ratelimit;

import java.time.Duration;

/** Token-bucket rate limiting (FR-3). Production: {@link Bucket4jRedisRateLimiter}, state shared through Redis. */
public interface RateLimiter {

    /** A named limit: capacity requests per period, refilled gradually (greedy refill). */
    record Limit(String scope, long capacity, Duration period) {
    }

    /** @param retryAfterSeconds when the next request would be allowed (0 if this one was) */
    record Decision(boolean allowed, long retryAfterSeconds) {
        public static final Decision ALLOW = new Decision(true, 0);
    }

    /** Takes one token from bucket rl:{scope}:{key}. */
    Decision tryConsume(Limit limit, String key);
}
