package dev.nithish.privacyvault.dsar;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.Test;

/** FR-6.2, FR-6.5 (grace), FR-7.1 (flags). Pure logic, no Spring. */
class DsarStateMachineTest {

    static final Instant T0 = Instant.parse("2026-12-01T09:00:00Z");

    @Test
    void dueDateIsReceivedPlus30Days() {
        var r = DsarRequest.received(UUID.randomUUID(), DsarType.EXPORT, T0);
        assertThat(r.getStatus()).isEqualTo(DsarStatus.RECEIVED);
        assertThat(r.getDueAt()).isEqualTo(T0.plus(Duration.ofDays(30)));
    }

    @Test
    void happyPathAndTimestamps() {
        var r = DsarRequest.received(UUID.randomUUID(), DsarType.EXPORT, T0);
        r.moveTo(DsarStatus.VERIFIED, T0.plusSeconds(1));
        r.moveTo(DsarStatus.IN_PROGRESS, T0.plusSeconds(2));
        r.moveTo(DsarStatus.COMPLETED, T0.plusSeconds(3));
        assertThat(r.getVerifiedAt()).isEqualTo(T0.plusSeconds(1));
        assertThat(r.getCompletedAt()).isEqualTo(T0.plusSeconds(3));
        assertThat(r.getExecuteAfter()).isNull(); // grace period is for deletions only
    }

    @Test
    void verifiedDeletionGetsA7DayGracePeriod() {
        var r = DsarRequest.received(UUID.randomUUID(), DsarType.DELETION, T0);
        r.moveTo(DsarStatus.VERIFIED, T0);
        assertThat(r.getExecuteAfter()).isEqualTo(T0.plus(Duration.ofDays(7)));
    }

    @Test
    void illegalTransitionsAreRefused() {
        var r = DsarRequest.received(UUID.randomUUID(), DsarType.EXPORT, T0);
        assertThatThrownBy(() -> r.moveTo(DsarStatus.COMPLETED, T0)).isInstanceOf(IllegalDsarTransitionException.class);
        assertThatThrownBy(() -> r.moveTo(DsarStatus.CANCELLED, T0)).isInstanceOf(IllegalDsarTransitionException.class);
        r.moveTo(DsarStatus.VERIFIED, T0);
        r.moveTo(DsarStatus.IN_PROGRESS, T0);
        assertThatThrownBy(() -> r.moveTo(DsarStatus.CANCELLED, T0)) // too late to cancel once processing started
                .isInstanceOf(IllegalDsarTransitionException.class);
        r.moveTo(DsarStatus.COMPLETED, T0);
        for (DsarStatus s : DsarStatus.values()) {
            assertThatThrownBy(() -> r.moveTo(s, T0)).isInstanceOf(IllegalDsarTransitionException.class);
        }
    }

    @Test
    void rejectionKeepsTheReason() {
        var r = DsarRequest.received(UUID.randomUUID(), DsarType.DELETION, T0);
        r.moveTo(DsarStatus.VERIFIED, T0);
        r.reject("Legal hold: open dispute (case 2026-17).", T0.plusSeconds(5));
        assertThat(r.getStatus()).isEqualTo(DsarStatus.REJECTED);
        assertThat(r.getReason()).contains("Legal hold");
        assertThat(r.getCompletedAt()).isEqualTo(T0.plusSeconds(5));
    }

    @Test
    void deadlineFlags_23DaysOldIsWarning_31DaysOldIsOverdue() {
        var r = DsarRequest.received(UUID.randomUUID(), DsarType.EXPORT, T0);
        r.moveTo(DsarStatus.VERIFIED, T0);
        assertThat(DeadlineFlag.of(r, T0.plus(Duration.ofDays(22)))).isEqualTo(DeadlineFlag.OK);
        assertThat(DeadlineFlag.of(r, T0.plus(Duration.ofDays(23)))).isEqualTo(DeadlineFlag.WARNING);
        assertThat(DeadlineFlag.of(r, T0.plus(Duration.ofDays(30)))).isEqualTo(DeadlineFlag.OVERDUE);
        assertThat(DeadlineFlag.of(r, T0.plus(Duration.ofDays(31)))).isEqualTo(DeadlineFlag.OVERDUE);
        r.moveTo(DsarStatus.CANCELLED, T0.plus(Duration.ofDays(31)));
        assertThat(DeadlineFlag.of(r, T0.plus(Duration.ofDays(40)))).isEqualTo(DeadlineFlag.CLOSED);
    }
}
