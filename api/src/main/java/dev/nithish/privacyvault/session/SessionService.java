package dev.nithish.privacyvault.session;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;
import org.springframework.stereotype.Service;

/**
 * Server-side sessions (security rule 3, FR-2.1, 2.2, 2.5). A JWT alone cannot be revoked before it expires; by
 * checking session:{sid} on every request, logout and revocation take effect on the very next request.
 *
 * Timeouts are enforced here with the injectable Clock (testable); the Redis TTL only garbage-collects.
 *   idle      30 min since the last request or refresh
 *   absolute  7 days since login, however active the session is
 */
@Service
public class SessionService {

    public static final Duration IDLE_TIMEOUT = Duration.ofMinutes(30);
    public static final Duration ABSOLUTE_TIMEOUT = Duration.ofDays(7);
    /** last_seen is rewritten at most once a minute: saves a Redis write per request (Upstash quota). */
    static final Duration TOUCH_INTERVAL = Duration.ofSeconds(60);

    private final SessionStore store;
    private final Clock clock;

    public SessionService(SessionStore store, Clock clock) {
        this.store = store;
        this.clock = clock;
    }

    /** Called on successful GitHub login. */
    public SessionInfo create(UUID userId, String device, String ipTrunc) {
        Instant now = clock.instant();
        var session = new SessionInfo(UUID.randomUUID(), userId, device, ipTrunc, now, now,
                now.plus(ABSOLUTE_TIMEOUT), null);
        store.save(session, ttl(session, now));
        return session;
    }

    /**
     * The per-request check. Empty means: no such session, someone else's session, or timed out (then it is
     * deleted). A valid session has its last_seen refreshed, which is what keeps it from going idle.
     */
    public Optional<SessionInfo> validate(UUID sessionId, UUID userId) {
        if (sessionId == null || userId == null) {
            return Optional.empty();
        }
        Optional<SessionInfo> found = store.find(sessionId);
        if (found.isEmpty() || !found.get().userId().equals(userId)) {
            return Optional.empty();
        }
        SessionInfo s = found.get();
        Instant now = clock.instant();
        if (isExpired(s, now)) {
            store.delete(s.id(), s.userId());
            return Optional.empty();
        }
        if (Duration.between(s.lastSeenAt(), now).compareTo(TOUCH_INTERVAL) >= 0) {
            s = s.withLastSeen(now);
            store.save(s, ttl(s, now));
        }
        return Optional.of(s);
    }

    /** Logout of one session (its refresh-token family is revoked by the caller). */
    public void end(UUID sessionId, UUID userId) {
        store.delete(sessionId, userId);
    }

    boolean isExpired(SessionInfo s, Instant now) {
        return !now.isBefore(s.absoluteExpiresAt())
                || Duration.between(s.lastSeenAt(), now).compareTo(IDLE_TIMEOUT) >= 0;
    }

    /** Redis TTL: until idle expiry, but never beyond the absolute expiry. */
    static Duration ttl(SessionInfo s, Instant now) {
        Duration untilAbsolute = Duration.between(now, s.absoluteExpiresAt());
        Duration ttl = untilAbsolute.compareTo(IDLE_TIMEOUT) < 0 ? untilAbsolute : IDLE_TIMEOUT;
        return ttl.compareTo(Duration.ofSeconds(1)) < 0 ? Duration.ofSeconds(1) : ttl;
    }
}
