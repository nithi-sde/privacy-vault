package dev.nithish.privacyvault.session;

import java.time.Duration;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

/** Persistence for sessions. Production: {@link RedisSessionStore}. Kept as an interface so logic is unit-testable. */
public interface SessionStore {

    /** Writes the session and indexes it under its user. ttl is a garbage-collection bound, not the security check. */
    void save(SessionInfo session, Duration ttl);

    Optional<SessionInfo> find(UUID sessionId);

    void delete(UUID sessionId, UUID userId);

    /** Ids indexed for the user; may contain ids whose session already expired (callers prune). */
    Set<UUID> sessionIdsOf(UUID userId);
}
