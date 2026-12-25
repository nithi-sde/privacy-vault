package dev.nithish.privacyvault.dsar;

import java.time.Duration;
import java.time.Instant;

/** FR-7.1: an open request with 7 days or less left is a WARNING; past due_at it is OVERDUE. */
public enum DeadlineFlag {
    OK, WARNING, OVERDUE, CLOSED;

    public static final Duration WARNING_WINDOW = Duration.ofDays(7);

    public static DeadlineFlag of(DsarRequest r, Instant now) {
        if (r.getStatus().isTerminal()) {
            return CLOSED;
        }
        if (!now.isBefore(r.getDueAt())) {
            return OVERDUE;
        }
        return Duration.between(now, r.getDueAt()).compareTo(WARNING_WINDOW) <= 0 ? WARNING : OK;
    }
}
