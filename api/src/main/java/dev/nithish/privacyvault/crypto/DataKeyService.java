package dev.nithish.privacyvault.crypto;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.sql.Timestamp;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

/**
 * Per-user data keys (FR-5.2) and crypto-shredding (FR-5.5).
 *
 * Plain JDBC on purpose: this is called from inside JPA attribute converters during a flush, where issuing
 * JPA queries would re-enter Hibernate. JdbcTemplate joins the same transaction/connection.
 *
 * Unwrapped keys are cached briefly in memory (bounded LRU, 10 min) to avoid an unwrap per field read. The
 * cache is evicted on shred; the TTL bounds staleness if more than one instance ever runs.
 */
@Service
public class DataKeyService {

    private static final Duration CACHE_TTL = Duration.ofMinutes(10);
    private static final int CACHE_MAX = 10_000;

    private record Cached(SecretKey key, Instant at) {
    }

    private final JdbcTemplate jdbc;
    private final MasterKey master;
    private final Clock clock;
    private final SecureRandom random = new SecureRandom();
    private final Map<UUID, Cached> cache = new LinkedHashMap<>(256, 0.75f, true) {
        @Override
        protected boolean removeEldestEntry(Map.Entry<UUID, Cached> eldest) {
            return size() > CACHE_MAX;
        }
    };

    public DataKeyService(JdbcTemplate jdbc, MasterKey master, Clock clock) {
        this.jdbc = jdbc;
        this.master = master;
        this.clock = clock;
    }

    /** Creates the user's data key if it does not exist yet. Safe to call on every login. */
    public void ensureKey(UUID userId) {
        byte[] raw = new byte[32];
        random.nextBytes(raw);
        String wrapped = Base64.getEncoder().encodeToString(AesGcm.encrypt(master.secretKey(), raw, aad(userId)));
        jdbc.update("insert into user_keys (user_id, wrapped_data_key, created_at) values (?, ?, ?) "
                + "on conflict (user_id) do nothing", userId, wrapped, Timestamp.from(clock.instant()));
    }

    /** @throws KeyShreddedException if the user's key was destroyed */
    public SecretKey keyFor(UUID userId) {
        Instant now = clock.instant();
        synchronized (cache) {
            Cached c = cache.get(userId);
            if (c != null && Duration.between(c.at(), now).compareTo(CACHE_TTL) < 0) {
                return c.key();
            }
        }
        var rows = jdbc.queryForList("select wrapped_data_key from user_keys where user_id = ?", String.class, userId);
        if (rows.isEmpty()) {
            throw new KeyShreddedException();
        }
        byte[] raw = AesGcm.decrypt(master.secretKey(), Base64.getDecoder().decode(rows.get(0)), aad(userId));
        SecretKey key = new SecretKeySpec(raw, "AES");
        synchronized (cache) {
            cache.put(userId, new Cached(key, now));
        }
        return key;
    }

    /** FR-5.5 crypto-shredding: after this, nothing encrypted for this user can ever be decrypted again. */
    public void shred(UUID userId) {
        jdbc.update("delete from user_keys where user_id = ?", userId);
        synchronized (cache) {
            cache.remove(userId);
        }
    }

    /** The wrapped key is bound to its user: swapping two users' wrapped keys makes both fail to unwrap. */
    private static byte[] aad(UUID userId) {
        return ("pv:user-key:" + userId).getBytes(StandardCharsets.UTF_8);
    }
}
