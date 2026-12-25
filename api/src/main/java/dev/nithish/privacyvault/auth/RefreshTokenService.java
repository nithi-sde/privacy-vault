package dev.nithish.privacyvault.auth;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Pattern;
import dev.nithish.privacyvault.audit.AuditAction;
import dev.nithish.privacyvault.audit.AuditResult;
import dev.nithish.privacyvault.audit.AuditService;
import dev.nithish.privacyvault.session.SessionService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * FR-1.4 / FR-1.5. Opaque 256-bit refresh tokens, stored only as SHA-256 hashes, rotated on every use.
 * Presenting a token that was already used (or revoked) means it leaked or was replayed, so the whole
 * family (every token from that login) is revoked.
 *
 * All tokens in a family share the first token's expiry, so a login lasts at most 7 days (absolute
 * session limit, security rule 3) no matter how often it is rotated.
 */
@Service
public class RefreshTokenService {

    public static final Duration TTL = Duration.ofDays(7);

    /** 32 random bytes in unpadded base64url is exactly 43 characters; anything else is rejected early. */
    private static final Pattern WELL_FORMED = Pattern.compile("^[A-Za-z0-9_-]{43}$");

    private static final Logger log = LoggerFactory.getLogger(RefreshTokenService.class);

    /** The raw token is returned once so it can be set as a cookie. It is never stored or logged. */
    public record Issued(String rawToken, Instant expiresAt) {
    }

    public record Rotation(String rawToken, Instant expiresAt, UUID userId, Role role, UUID sessionId) {
    }

    /** Who was logged out, so the caller can end the matching session. */
    public record Revoked(UUID userId, UUID sessionId) {
    }

    private final RefreshTokenRepository tokens;
    private final UserRepository users;
    private final SessionService sessions;
    private final AuditService audit;
    private final Clock clock;
    private final SecureRandom random = new SecureRandom();

    public RefreshTokenService(RefreshTokenRepository tokens, UserRepository users, SessionService sessions,
            AuditService audit, Clock clock) {
        this.audit = audit;
        this.tokens = tokens;
        this.users = users;
        this.sessions = sessions;
        this.clock = clock;
    }

    /** Starts a new family for a fresh login. */
    @Transactional
    public Issued issue(UUID userId, UUID sessionId) {
        Instant now = clock.instant();
        return store(userId, UUID.randomUUID(), sessionId, now, now.plus(TTL));
    }

    /**
     * Exchanges a refresh token for its successor. noRollbackFor matters: when reuse is detected we revoke
     * the family and then throw, and that revocation must still be committed.
     */
    @Transactional(noRollbackFor = InvalidRefreshTokenException.class)
    public Rotation rotate(String rawToken) {
        if (rawToken == null || !WELL_FORMED.matcher(rawToken).matches()) {
            throw new InvalidRefreshTokenException();
        }
        Instant now = clock.instant();
        RefreshToken current = tokens.findByTokenHash(hash(rawToken)).orElseThrow(InvalidRefreshTokenException::new);

        if (current.getUsedAt() != null || current.getRevokedAt() != null) {
            throw reuseDetected(current, now);
        }
        if (!now.isBefore(current.getExpiresAt())) {
            throw new InvalidRefreshTokenException();
        }
        // Claim it atomically; if a parallel request already did, that is reuse too.
        if (tokens.markUsed(current.getId(), now) != 1) {
            throw reuseDetected(current, now);
        }
        var user = users.findById(current.getUserId()).orElse(null);
        if (user == null || user.getStatus() != UserStatus.ACTIVE) {
            tokens.revokeFamily(current.getFamilyId(), now);
            throw new InvalidRefreshTokenException();
        }
        // The session must still be alive (not logged out, revoked, idle 30 min or older than 7 days).
        // Validating also counts the refresh as activity, which keeps an open tab's session from idling out.
        if (sessions.validate(current.getSessionId(), user.getId()).isEmpty()) {
            tokens.revokeFamily(current.getFamilyId(), now);
            throw new InvalidRefreshTokenException();
        }
        Issued next = store(current.getUserId(), current.getFamilyId(), current.getSessionId(), now,
                current.getExpiresAt());
        return new Rotation(next.rawToken(), next.expiresAt(), user.getId(), user.getRole(), current.getSessionId());
    }

    /** Session behind a refresh token, for the per-session refresh rate limit (FR-3.2). No state change. */
    @Transactional(readOnly = true)
    public Optional<UUID> sessionOf(String rawToken) {
        if (rawToken == null || !WELL_FORMED.matcher(rawToken).matches()) {
            return Optional.empty();
        }
        return tokens.findByTokenHash(hash(rawToken)).map(RefreshToken::getSessionId);
    }

    /** Owner of a token that is still usable (not used, revoked or expired), without rotating it. For step-up. */
    @Transactional(readOnly = true)
    public Optional<Revoked> peekActive(String rawToken) {
        if (rawToken == null || !WELL_FORMED.matcher(rawToken).matches()) {
            return Optional.empty();
        }
        Instant now = clock.instant();
        return tokens.findByTokenHash(hash(rawToken))
                .filter(t -> t.getUsedAt() == null && t.getRevokedAt() == null && now.isBefore(t.getExpiresAt()))
                .map(t -> new Revoked(t.getUserId(), t.getSessionId()));
    }

    /**
     * Logout (Day 6). Revokes the whole family of the presented token, whether it is current, already used or
     * expired: logging out must always work. Unknown or malformed tokens are ignored (logout is idempotent and
     * must not tell a caller whether a token exists).
     */
    @Transactional
    public Optional<Revoked> revoke(String rawToken) {
        if (rawToken == null || !WELL_FORMED.matcher(rawToken).matches()) {
            return Optional.empty();
        }
        return tokens.findByTokenHash(hash(rawToken)).map(t -> {
            tokens.revokeFamily(t.getFamilyId(), clock.instant());
            return new Revoked(t.getUserId(), t.getSessionId());
        });
    }

    private Issued store(UUID userId, UUID familyId, UUID sessionId, Instant now, Instant expiresAt) {
        byte[] bytes = new byte[32]; // 256 bits
        random.nextBytes(bytes);
        String raw = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        tokens.save(new RefreshToken(UUID.randomUUID(), userId, familyId, sessionId, hash(raw), now, expiresAt));
        return new Issued(raw, expiresAt);
    }

    private InvalidRefreshTokenException reuseDetected(RefreshToken token, Instant now) {
        tokens.revokeFamily(token.getFamilyId(), now);
        // Ids only: no token, no hash, no PII. Audit row in its own transaction: it must survive the 401.
        log.warn("security_event=refresh_token_reuse user_id={} family_id={}", token.getUserId(),
                token.getFamilyId());
        audit.recordIndependent(AuditAction.REFRESH_TOKEN_REUSE, null, token.getUserId(),
                "family:" + token.getFamilyId(), AuditResult.DENIED);
        return new InvalidRefreshTokenException();
    }

    static String hash(String raw) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(raw.getBytes(StandardCharsets.US_ASCII));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}
