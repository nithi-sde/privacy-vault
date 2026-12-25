package dev.nithish.privacyvault.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.springframework.test.util.ReflectionTestUtils;

/**
 * No Spring, no DB, no Docker: the repository is an in-memory fake with the same claim/revoke semantics as
 * the SQL updates. FR-1.4 (hash only) and FR-1.5 (rotation, reuse revokes the family).
 */
class RefreshTokenServiceTest {

    static final Instant T0 = Instant.parse("2026-12-15T10:00:00Z");

    final List<RefreshToken> db = new ArrayList<>();
    final RefreshTokenRepository repo = mock(RefreshTokenRepository.class);
    final UserRepository users = mock(UserRepository.class);
    final dev.nithish.privacyvault.audit.AuditService audit = mock(dev.nithish.privacyvault.audit.AuditService.class);
    final dev.nithish.privacyvault.session.SessionService sessions =
            mock(dev.nithish.privacyvault.session.SessionService.class);
    final UUID userId = UUID.randomUUID();
    final UUID sessionId = UUID.randomUUID();
    Instant now = T0;
    final Clock clock = new Clock() {
        @Override public java.time.ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(java.time.ZoneId zone) { return this; }
        @Override public Instant instant() { return now; }
    };
    RefreshTokenService service;
    ListAppender<ILoggingEvent> logs;

    @BeforeEach
    void setUp() {
        when(repo.save(any())).thenAnswer(inv -> { db.add(inv.getArgument(0)); return inv.getArgument(0); });
        when(repo.findByTokenHash(any())).thenAnswer(inv -> db.stream()
                .filter(t -> t.getTokenHash().equals(inv.getArgument(0))).findFirst());
        when(repo.markUsed(any(), any())).thenAnswer(inv -> {
            RefreshToken t = byId(inv.getArgument(0));
            if (t.getUsedAt() != null || t.getRevokedAt() != null) {
                return 0;
            }
            ReflectionTestUtils.setField(t, "usedAt", inv.getArgument(1));
            return 1;
        });
        when(repo.revokeFamily(any(), any())).thenAnswer(inv -> {
            int n = 0;
            for (RefreshToken t : db) {
                if (t.getFamilyId().equals(inv.getArgument(0)) && t.getRevokedAt() == null) {
                    ReflectionTestUtils.setField(t, "revokedAt", inv.getArgument(1));
                    n++;
                }
            }
            return n;
        });
        when(users.findById(userId)).thenReturn(Optional.of(
                new UserAccount(userId, 42L, Role.PRIVACY_ADMIN, UserStatus.ACTIVE, T0)));
        when(sessions.validate(any(), any())).thenAnswer(inv -> java.util.Optional.of(
                new dev.nithish.privacyvault.session.SessionInfo(inv.getArgument(0), inv.getArgument(1), "d", "ip",
                        T0, T0, T0.plus(Duration.ofDays(7)), null)));
        service = new RefreshTokenService(repo, users, sessions, audit, clock);

        logs = new ListAppender<>();
        logs.start();
        ((Logger) LoggerFactory.getLogger(RefreshTokenService.class)).addAppender(logs);
    }

    @AfterEach
    void tearDown() {
        ((Logger) LoggerFactory.getLogger(RefreshTokenService.class)).detachAppender(logs);
    }

    private RefreshToken byId(UUID id) {
        return db.stream().filter(t -> t.getId().equals(id)).findFirst().orElseThrow();
    }

    @Test
    void issueStoresOnlyTheSha256HashOfA256BitToken() {
        var issued = service.issue(userId, sessionId);

        assertThat(issued.rawToken()).hasSize(43).matches("[A-Za-z0-9_-]+"); // 32 bytes, base64url
        assertThat(db).hasSize(1);
        var stored = db.get(0);
        assertThat(stored.getTokenHash()).hasSize(64).isEqualTo(RefreshTokenService.hash(issued.rawToken()))
                .isNotEqualTo(issued.rawToken());
        assertThat(stored.getExpiresAt()).isEqualTo(T0.plus(Duration.ofDays(7)));
        assertThat(issued.expiresAt()).isEqualTo(stored.getExpiresAt());
        assertThat(db.toString() + stored.getTokenHash()).doesNotContain(issued.rawToken());
    }

    @Test
    void tokensAreRandom() {
        assertThat(service.issue(userId, sessionId).rawToken())
                .isNotEqualTo(service.issue(userId, sessionId).rawToken());
    }

    @Test
    void rotationChainsTheSameFamilyAndSessionAndReturnsRoleForTheNewAccessToken() {
        var first = service.issue(userId, sessionId);

        var rotation = service.rotate(first.rawToken());

        assertThat(rotation.rawToken()).isNotEqualTo(first.rawToken());
        assertThat(rotation.userId()).isEqualTo(userId);
        assertThat(rotation.role()).isEqualTo(Role.PRIVACY_ADMIN);
        assertThat(rotation.sessionId()).isEqualTo(sessionId);
        assertThat(db).hasSize(2);
        assertThat(db.get(1).getFamilyId()).isEqualTo(db.get(0).getFamilyId());
        assertThat(db.get(1).getSessionId()).isEqualTo(sessionId);
        assertThat(db.get(0).getUsedAt()).isEqualTo(T0);
        assertThat(db.get(1).getUsedAt()).isNull();
    }

    @Test
    void rotationNeverExtendsTheSevenDayAbsoluteLimit() {
        var first = service.issue(userId, sessionId);
        now = T0.plus(Duration.ofDays(3));

        var rotation = service.rotate(first.rawToken());

        assertThat(rotation.expiresAt()).isEqualTo(T0.plus(Duration.ofDays(7)));
    }

    @Test
    void reusingARotatedTokenRevokesTheWholeFamilyIncludingTheNewestToken() {
        var t1 = service.issue(userId, sessionId);
        var t2 = service.rotate(t1.rawToken());
        var t3 = service.rotate(t2.rawToken());

        assertThatThrownBy(() -> service.rotate(t1.rawToken())).isInstanceOf(InvalidRefreshTokenException.class);

        assertThat(db).allSatisfy(t -> assertThat(t.getRevokedAt()).isNotNull());
        // The legitimate holder of the newest token is logged out too: the attacker may hold a copy.
        assertThatThrownBy(() -> service.rotate(t3.rawToken())).isInstanceOf(InvalidRefreshTokenException.class);
    }

    @Test
    void reuseWritesAnIndependentAuditRowSoItSurvivesTheFailedRequest() {
        var first = service.issue(userId, sessionId);
        service.rotate(first.rawToken());
        assertThatThrownBy(() -> service.rotate(first.rawToken())).isInstanceOf(InvalidRefreshTokenException.class);
        verify(audit).recordIndependent(org.mockito.ArgumentMatchers.eq(
                dev.nithish.privacyvault.audit.AuditAction.REFRESH_TOKEN_REUSE), org.mockito.ArgumentMatchers.isNull(),
                org.mockito.ArgumentMatchers.eq(userId), org.mockito.ArgumentMatchers.startsWith("family:"),
                org.mockito.ArgumentMatchers.eq(dev.nithish.privacyvault.audit.AuditResult.DENIED));
    }

    @Test
    void reuseWritesASecurityEventWithIdsOnly_neverTheTokenOrItsHash() {
        var t1 = service.issue(userId, sessionId);
        service.rotate(t1.rawToken());

        assertThatThrownBy(() -> service.rotate(t1.rawToken())).isInstanceOf(InvalidRefreshTokenException.class);

        assertThat(logs.list).hasSize(1);
        String line = logs.list.get(0).getFormattedMessage();
        assertThat(line).contains("refresh_token_reuse").contains(userId.toString())
                .contains(db.get(0).getFamilyId().toString())
                .doesNotContain(t1.rawToken()).doesNotContain(RefreshTokenService.hash(t1.rawToken()));
    }

    @Test
    void aParallelSecondUseOfTheSameTokenIsTreatedAsReuse() {
        var t1 = service.issue(userId, sessionId);
        // Another request claimed it between our read and our claim: the atomic update affects 0 rows.
        org.mockito.Mockito.doReturn(0).when(repo).markUsed(any(), any());

        assertThatThrownBy(() -> service.rotate(t1.rawToken())).isInstanceOf(InvalidRefreshTokenException.class);

        verify(repo).revokeFamily(db.get(0).getFamilyId(), T0);
        assertThat(db).hasSize(1); // no successor was issued
    }

    @Test
    void expiredTokenIsRejectedWithoutRevokingAnything() {
        var t1 = service.issue(userId, sessionId);
        now = T0.plus(Duration.ofDays(7));

        assertThatThrownBy(() -> service.rotate(t1.rawToken())).isInstanceOf(InvalidRefreshTokenException.class);

        verify(repo, never()).revokeFamily(any(), any());
        assertThat(db).hasSize(1);
    }

    @Test
    void unknownTokenIsRejected() {
        var unknown = "A".repeat(43);
        assertThatThrownBy(() -> service.rotate(unknown)).isInstanceOf(InvalidRefreshTokenException.class);
        assertThat(logs.list).isEmpty();
    }

    @Test
    void malformedTokensAreRejectedBeforeTouchingTheDatabase() {
        for (String bad : new String[] {null, "", "short", "A".repeat(44), "A".repeat(42) + "=", "A".repeat(42) + "'",
                "A".repeat(41) + "' "}) {
            assertThatThrownBy(() -> service.rotate(bad)).isInstanceOf(InvalidRefreshTokenException.class);
        }
        verifyNoInteractions(repo);
    }

    @Test
    void tokenOfAMissingUserIsRejectedAndItsFamilyRevoked() {
        var t1 = service.issue(userId, sessionId);
        when(users.findById(userId)).thenReturn(Optional.empty());

        assertThatThrownBy(() -> service.rotate(t1.rawToken())).isInstanceOf(InvalidRefreshTokenException.class);

        assertThat(db).hasSize(1);
        assertThat(db.get(0).getRevokedAt()).isNotNull();
    }

    // ---- Day 6: logout + forged / expired / reused tokens ------------------------------------------

    @Test
    void logoutRevokesTheFamilySoNeitherTheCurrentNorAnOldTokenWorksAfterwards() {
        var first = service.issue(userId, sessionId);
        var second = service.rotate(first.rawToken());

        var revoked = service.revoke(second.rawToken());

        assertThat(revoked).contains(new RefreshTokenService.Revoked(userId, sessionId));
        assertThat(db).allSatisfy(t -> assertThat(t.getRevokedAt()).isEqualTo(T0));
        assertThatThrownBy(() -> service.rotate(second.rawToken())).isInstanceOf(InvalidRefreshTokenException.class);
    }

    @Test
    void logoutWorksWithAnExpiredToken() {
        var first = service.issue(userId, sessionId);
        now = T0.plus(Duration.ofDays(8));

        assertThat(service.revoke(first.rawToken())).isPresent();
        assertThat(db.get(0).getRevokedAt()).isNotNull();
    }

    @Test
    void logoutWithUnknownOrMalformedTokensIsANoOp() {
        service.issue(userId, sessionId);

        assertThat(service.revoke(null)).isEmpty();
        assertThat(service.revoke("not a token")).isEmpty();
        assertThat(service.revoke("A".repeat(43))).isEmpty(); // well-formed but forged
        assertThat(db.get(0).getRevokedAt()).isNull();
    }

    @Test
    void aForgedButWellFormedTokenNeverRevokesSomeoneElsesFamily() {
        var real = service.issue(userId, sessionId);
        String forged = real.rawToken().substring(0, 42) + (real.rawToken().endsWith("A") ? "B" : "A");

        assertThatThrownBy(() -> service.rotate(forged)).isInstanceOf(InvalidRefreshTokenException.class);
        assertThat(db.get(0).getRevokedAt()).isNull();
        assertThat(service.rotate(real.rawToken()).userId()).isEqualTo(userId);
    }

    @Test
    void replayAfterExpiryIsStillTreatedAsReuseAndRevokes() {
        var first = service.issue(userId, sessionId);
        service.rotate(first.rawToken());
        now = T0.plus(Duration.ofDays(8));

        assertThatThrownBy(() -> service.rotate(first.rawToken())).isInstanceOf(InvalidRefreshTokenException.class);
        assertThat(db).allSatisfy(t -> assertThat(t.getRevokedAt()).isNotNull());
    }

    // ---- Day 7: the refresh needs a live session ----------------------------------------------------

    @Test
    void refreshOfALoggedOutRevokedOrTimedOutSessionFailsAndKillsTheFamily() {
        var first = service.issue(userId, sessionId);
        when(sessions.validate(sessionId, userId)).thenReturn(Optional.empty());

        assertThatThrownBy(() -> service.rotate(first.rawToken())).isInstanceOf(InvalidRefreshTokenException.class);
        assertThat(db).hasSize(1); // no successor issued
        assertThat(db.get(0).getRevokedAt()).isEqualTo(T0);
    }
}
