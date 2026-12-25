package dev.nithish.privacyvault.ratelimit;

/** Thrown by endpoints with their own limit (refresh, DSAR); GlobalExceptionHandler turns it into 429 + Retry-After. */
public class RateLimitExceededException extends RuntimeException {

    private final long retryAfterSeconds;

    public RateLimitExceededException(long retryAfterSeconds) {
        super("Rate limit exceeded");
        this.retryAfterSeconds = retryAfterSeconds;
    }

    public long retryAfterSeconds() {
        return retryAfterSeconds;
    }
}
