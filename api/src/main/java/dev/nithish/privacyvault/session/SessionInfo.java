package dev.nithish.privacyvault.session;

import java.time.Instant;
import java.util.UUID;

/**
 * One login session as stored in Redis (FR-2.1). Holds no PII beyond a coarse device label and a truncated IP.
 *
 * @param stepUpAt last time the user re-authenticated with GitHub for a sensitive action (FR-6.3), or null
 */
public record SessionInfo(UUID id, UUID userId, String device, String ipTrunc, Instant createdAt,
        Instant lastSeenAt, Instant absoluteExpiresAt, Instant stepUpAt) {

    public SessionInfo withLastSeen(Instant t) {
        return new SessionInfo(id, userId, device, ipTrunc, createdAt, t, absoluteExpiresAt, stepUpAt);
    }

    public SessionInfo withStepUp(Instant t) {
        return new SessionInfo(id, userId, device, ipTrunc, createdAt, lastSeenAt, absoluteExpiresAt, t);
    }
}
