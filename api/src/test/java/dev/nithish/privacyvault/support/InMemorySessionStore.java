package dev.nithish.privacyvault.support;

import dev.nithish.privacyvault.session.SessionInfo;
import dev.nithish.privacyvault.session.SessionStore;
import java.time.Duration;
import java.util.HashSet;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/** Same contract as RedisSessionStore, minus TTLs (expiry is enforced by SessionService with the Clock). */
public class InMemorySessionStore implements SessionStore {

    public final Map<UUID, SessionInfo> sessions = new ConcurrentHashMap<>();
    public final Map<UUID, Set<UUID>> index = new ConcurrentHashMap<>();

    @Override
    public void save(SessionInfo s, Duration ttl) {
        sessions.put(s.id(), s);
        index.computeIfAbsent(s.userId(), k -> ConcurrentHashMap.newKeySet()).add(s.id());
    }

    @Override
    public Optional<SessionInfo> find(UUID id) {
        return Optional.ofNullable(sessions.get(id));
    }

    @Override
    public void delete(UUID id, UUID userId) {
        sessions.remove(id);
        index.getOrDefault(userId, new HashSet<>()).remove(id);
    }

    @Override
    public Set<UUID> sessionIdsOf(UUID userId) {
        return new HashSet<>(index.getOrDefault(userId, Set.of()));
    }
}
