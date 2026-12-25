package dev.nithish.privacyvault.session;

import java.time.Clock;
import java.time.Duration;
import dev.nithish.privacyvault.audit.AuditAction;
import dev.nithish.privacyvault.audit.AuditService;
import dev.nithish.privacyvault.auth.RefreshTokenRepository;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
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
    /** FR-2.4: the 6th login revokes the oldest session. */
    public static final int MAX_SESSIONS = 5;

    private final SessionStore store;
    private final RefreshTokenRepository refreshTokens;
    private final AuditService audit;
    private final Clock clock;

    public SessionService(SessionStore store, RefreshTokenRepository refreshTokens, AuditService audit, Clock clock) {
        this.audit = audit;
        this.store = store;
        this.refreshTokens = refreshTokens;
        this.clock = clock;
    }

    /** Called on successful GitHub login. Enforces the 5-session cap by revoking the oldest (FR-2.4). */
    public SessionInfo create(UUID userId, String device, String ipTrunc) {
        Instant now = clock.instant();
        List<SessionInfo> live = new ArrayList<>(list(userId));
        live.sort(Comparator.comparing(SessionInfo::createdAt));
        while (live.size() >= MAX_SESSIONS) {
            SessionInfo oldest = live.remove(0);
            revokeInternal(oldest);
            audit.record(AuditAction.SESSION_EVICTED, userId, userId, "session:" + oldest.id());
        }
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

    /** FR-2.3: the user's live sessions, newest first. Expired or dangling index entries are cleaned up. */
    public List<SessionInfo> list(UUID userId) {
        Instant now = clock.instant();
        List<SessionInfo> out = new ArrayList<>();
        for (UUID id : store.sessionIdsOf(userId)) {
            Optional<SessionInfo> s = store.find(id);
            if (s.isEmpty() || !s.get().userId().equals(userId)) {
                store.delete(id, userId); // index entry whose session already expired in Redis
            } else if (isExpired(s.get(), now)) {
                store.delete(id, userId);
            } else {
                out.add(s.get());
            }
        }
        out.sort(Comparator.comparing(SessionInfo::createdAt).reversed());
        return out;
    }

    /**
     * FR-2.3: revoke one of the caller's own sessions. Returns false if it does not exist or belongs to
     * someone else; the controller turns both into the same 404 so session ids cannot be probed.
     */
    public boolean revoke(UUID userId, UUID sessionId) {
        Optional<SessionInfo> s = store.find(sessionId);
        if (s.isEmpty() || !s.get().userId().equals(userId)) {
            return false;
        }
        revokeInternal(s.get());
        return true;
    }

    /** FR-2.3: log out everywhere, the current session included. Returns how many sessions were ended. */
    public int revokeAll(UUID userId) {
        int n = 0;
        for (UUID id : store.sessionIdsOf(userId)) {
            store.delete(id, userId);
            n++;
        }
        refreshTokens.revokeUser(userId, clock.instant());
        return n;
    }

    private void revokeInternal(SessionInfo s) {
        store.delete(s.id(), s.userId());
        refreshTokens.revokeSession(s.id(), clock.instant());
    }

    /** FR-6.3: the user just re-authenticated with GitHub in this session. */
    public boolean markStepUp(UUID sessionId, UUID userId) {
        Optional<SessionInfo> s = validate(sessionId, userId);
        if (s.isEmpty()) {
            return false;
        }
        Instant now = clock.instant();
        SessionInfo updated = s.get().withStepUp(now).withLastSeen(now);
        store.save(updated, ttl(updated, now));
        return true;
    }

    /** A step-up authorises one sensitive action, not a 5-minute free-for-all. */
    public void consumeStepUp(UUID sessionId, UUID userId) {
        store.find(sessionId).filter(s -> s.userId().equals(userId)).ifPresent(s -> {
            Instant now = clock.instant();
            SessionInfo updated = s.withStepUp(null);
            store.save(updated, ttl(updated, now));
        });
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
