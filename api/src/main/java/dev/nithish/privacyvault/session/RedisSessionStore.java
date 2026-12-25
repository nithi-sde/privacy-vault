package dev.nithish.privacyvault.session;

import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.springframework.dao.DataAccessException;
import org.springframework.data.redis.core.RedisOperations;
import org.springframework.data.redis.core.SessionCallback;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Component;

/**
 * Redis layout (requirements data model):
 *   session:{id}            hash: user_id, device, ip_trunc, created, last_seen, abs_exp, step_up  (TTL)
 *   user_sessions:{userId}  set of session ids (TTL = 7 days, refreshed on every new session)
 * Values are ids, epoch millis and coarse labels only; no PII.
 */
@Component
public class RedisSessionStore implements SessionStore {

    private static final Duration INDEX_TTL = SessionService.ABSOLUTE_TIMEOUT.plusHours(1);

    private final StringRedisTemplate redis;

    public RedisSessionStore(StringRedisTemplate redis) {
        this.redis = redis;
    }

    static String sessionKey(UUID id) {
        return "session:" + id;
    }

    static String userKey(UUID userId) {
        return "user_sessions:" + userId;
    }

    @Override
    public void save(SessionInfo s, Duration ttl) {
        Map<String, String> h = new HashMap<>();
        h.put("user_id", s.userId().toString());
        h.put("device", s.device());
        h.put("ip_trunc", s.ipTrunc());
        h.put("created", Long.toString(s.createdAt().toEpochMilli()));
        h.put("last_seen", Long.toString(s.lastSeenAt().toEpochMilli()));
        h.put("abs_exp", Long.toString(s.absoluteExpiresAt().toEpochMilli()));
        h.put("step_up", s.stepUpAt() == null ? "" : Long.toString(s.stepUpAt().toEpochMilli()));
        String key = sessionKey(s.id());
        String index = userKey(s.userId());
        // MULTI/EXEC so a session is never visible without its TTL or its index entry.
        redis.execute(new SessionCallback<List<Object>>() {
            @Override
            @SuppressWarnings({"unchecked", "rawtypes"})
            public List<Object> execute(RedisOperations ops) throws DataAccessException {
                ops.multi();
                ops.opsForHash().putAll(key, h);
                ops.expire(key, ttl);
                ops.opsForSet().add(index, s.id().toString());
                ops.expire(index, INDEX_TTL);
                return ops.exec();
            }
        });
    }

    @Override
    public Optional<SessionInfo> find(UUID id) {
        Map<Object, Object> h = redis.opsForHash().entries(sessionKey(id));
        if (h.isEmpty()) {
            return Optional.empty();
        }
        try {
            String stepUp = (String) h.getOrDefault("step_up", "");
            return Optional.of(new SessionInfo(id,
                    UUID.fromString((String) h.get("user_id")),
                    (String) h.get("device"),
                    (String) h.get("ip_trunc"),
                    millis(h.get("created")),
                    millis(h.get("last_seen")),
                    millis(h.get("abs_exp")),
                    stepUp.isEmpty() ? null : millis(stepUp)));
        } catch (RuntimeException corrupt) { // missing/garbled field: treat as no session (fail closed)
            return Optional.empty();
        }
    }

    @Override
    public void delete(UUID sessionId, UUID userId) {
        redis.delete(sessionKey(sessionId));
        redis.opsForSet().remove(userKey(userId), sessionId.toString());
    }

    @Override
    public Set<UUID> sessionIdsOf(UUID userId) {
        Set<String> ids = redis.opsForSet().members(userKey(userId));
        Set<UUID> out = new HashSet<>();
        if (ids != null) {
            for (String id : ids) {
                try {
                    out.add(UUID.fromString(id));
                } catch (IllegalArgumentException ignored) {
                    redis.opsForSet().remove(userKey(userId), id);
                }
            }
        }
        return out;
    }

    private static Instant millis(Object v) {
        return Instant.ofEpochMilli(Long.parseLong((String) v));
    }
}
