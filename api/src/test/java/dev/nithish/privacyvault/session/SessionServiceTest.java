package dev.nithish.privacyvault.session;

import static org.assertj.core.api.Assertions.assertThat;

import dev.nithish.privacyvault.support.InMemorySessionStore;
import dev.nithish.privacyvault.support.MutableClock;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.Test;

/** FR-2.1, 2.2, 2.5 with a controllable clock. No Redis needed: the store contract is the same. */
class SessionServiceTest {

    final InMemorySessionStore store = new InMemorySessionStore();
    final MutableClock clock = new MutableClock();
    final dev.nithish.privacyvault.auth.RefreshTokenRepository refreshTokens =
            org.mockito.Mockito.mock(dev.nithish.privacyvault.auth.RefreshTokenRepository.class);
    final SessionService sessions = new SessionService(store, refreshTokens,
            org.mockito.Mockito.mock(dev.nithish.privacyvault.audit.AuditService.class), clock);
    final UUID user = UUID.randomUUID();

    @Test
    void createStoresIdsCoarseDeviceAndTruncatedIpWithA7DayAbsoluteLimit() {
        var s = sessions.create(user, "Firefox on Linux", "198.51.100.0");

        assertThat(store.sessions).containsKey(s.id());
        assertThat(store.index.get(user)).containsExactly(s.id());
        assertThat(Duration.between(s.createdAt(), s.absoluteExpiresAt())).isEqualTo(Duration.ofDays(7));
        assertThat(sessions.validate(s.id(), user)).isPresent();
    }

    @Test
    void unknownSessionOrSomeoneElsesSessionIsRejected() {
        var s = sessions.create(user, "d", "ip");

        assertThat(sessions.validate(UUID.randomUUID(), user)).isEmpty();
        assertThat(sessions.validate(s.id(), UUID.randomUUID())).isEmpty(); // token for user B naming A's sid
        assertThat(sessions.validate(null, user)).isEmpty();
        assertThat(store.sessions).containsKey(s.id()); // a mismatch must not delete the real owner's session
    }

    @Test
    void idleFor30MinutesExpiresAndDeletesTheSession() {
        var s = sessions.create(user, "d", "ip");
        clock.advance(Duration.ofMinutes(29));
        assertThat(sessions.validate(s.id(), user)).isPresent(); // activity at 29 min resets the idle timer

        clock.advance(Duration.ofMinutes(29));
        assertThat(sessions.validate(s.id(), user)).isPresent();

        clock.advance(Duration.ofMinutes(30));
        assertThat(sessions.validate(s.id(), user)).isEmpty();
        assertThat(store.sessions).doesNotContainKey(s.id());
    }

    @Test
    void absoluteTimeoutOf7DaysWinsEvenForAnActiveSession() {
        var s = sessions.create(user, "d", "ip");
        for (int i = 0; i < 7 * 24 * 3 - 1; i++) { // a request every 20 minutes for almost 7 days
            clock.advance(Duration.ofMinutes(20));
            assertThat(sessions.validate(s.id(), user)).as("after %d min", (i + 1) * 20).isPresent();
        }
        clock.advance(Duration.ofMinutes(20));
        assertThat(sessions.validate(s.id(), user)).isEmpty();
    }

    @Test
    void lastSeenIsRewrittenAtMostOncePerMinute() {
        var s = sessions.create(user, "d", "ip");
        clock.advance(Duration.ofSeconds(30));
        sessions.validate(s.id(), user);
        assertThat(store.sessions.get(s.id()).lastSeenAt()).isEqualTo(s.lastSeenAt());

        clock.advance(Duration.ofSeconds(31));
        sessions.validate(s.id(), user);
        assertThat(store.sessions.get(s.id()).lastSeenAt()).isAfter(s.lastSeenAt());
    }

    @Test
    void endDeletesImmediately() {
        var s = sessions.create(user, "d", "ip");
        sessions.end(s.id(), user);
        assertThat(sessions.validate(s.id(), user)).isEmpty();
    }

    @Test
    void redisTtlNeverOutlivesTheAbsoluteExpiry() {
        Instant now = Instant.parse("2026-12-20T00:00:00Z");
        var fresh = new SessionInfo(UUID.randomUUID(), user, "d", "ip", now, now, now.plus(Duration.ofDays(7)), null);
        assertThat(SessionService.ttl(fresh, now)).isEqualTo(Duration.ofMinutes(30));
        assertThat(SessionService.ttl(fresh, now.plus(Duration.ofDays(7)).minusSeconds(120)))
                .isEqualTo(Duration.ofSeconds(120));
    }

    // ---- Day 8: list, revoke one, revoke all, cap of 5 ------------------------------------------------

    @Test
    void listShowsOnlyLiveOwnSessionsNewestFirstAndPrunesDeadEntries() {
        var a = sessions.create(user, "d1", "ip");
        clock.advance(Duration.ofSeconds(1));
        var b = sessions.create(user, "d2", "ip");
        sessions.create(UUID.randomUUID(), "other user", "ip");
        store.index.get(user).add(UUID.randomUUID()); // dangling id (session expired in Redis)

        assertThat(sessions.list(user)).extracting(SessionInfo::id).containsExactly(b.id(), a.id());
        assertThat(store.index.get(user)).hasSize(2);
    }

    @Test
    void revokeOnlyWorksOnOwnSessionsAndAlsoRevokesItsRefreshTokens() {
        var mine = sessions.create(user, "d", "ip");
        var theirs = sessions.create(UUID.randomUUID(), "d", "ip");

        assertThat(sessions.revoke(user, theirs.id())).isFalse();
        assertThat(store.sessions).containsKey(theirs.id());

        assertThat(sessions.revoke(user, mine.id())).isTrue();
        assertThat(store.sessions).doesNotContainKey(mine.id());
        org.mockito.Mockito.verify(refreshTokens).revokeSession(org.mockito.ArgumentMatchers.eq(mine.id()),
                org.mockito.ArgumentMatchers.any());
    }

    @Test
    void revokeAllEndsEverySessionOfTheUserOnly() {
        sessions.create(user, "d", "ip");
        sessions.create(user, "d", "ip");
        var other = sessions.create(UUID.randomUUID(), "d", "ip");

        assertThat(sessions.revokeAll(user)).isEqualTo(2);
        assertThat(sessions.list(user)).isEmpty();
        assertThat(store.sessions).containsOnlyKeys(other.id());
        org.mockito.Mockito.verify(refreshTokens).revokeUser(org.mockito.ArgumentMatchers.eq(user),
                org.mockito.ArgumentMatchers.any());
    }

    @Test
    void sixthLoginRevokesTheOldestSession() {
        var first = sessions.create(user, "first", "ip");
        for (int i = 0; i < 4; i++) {
            clock.advance(Duration.ofSeconds(1));
            sessions.create(user, "d" + i, "ip");
        }
        assertThat(sessions.list(user)).hasSize(5);

        clock.advance(Duration.ofSeconds(1));
        var sixth = sessions.create(user, "sixth", "ip");

        var live = sessions.list(user);
        assertThat(live).hasSize(5).extracting(SessionInfo::id).contains(sixth.id()).doesNotContain(first.id());
        assertThat(sessions.validate(first.id(), user)).isEmpty();
    }
}
