package dev.nithish.privacyvault.dsar;

import java.util.EnumSet;
import java.util.Map;
import java.util.Set;

/**
 * FR-6.2 state machine:
 *
 *   RECEIVED -> VERIFIED -> IN_PROGRESS -> COMPLETED
 *      |           |            |
 *      +-----------+------------+--> REJECTED (with a reason, FR-6.6)
 *                  +--> CANCELLED (by the user, before processing starts; e.g. during the deletion grace period)
 *
 * CANCELLED is an addition to the five statuses in the requirements: a user withdrawing their own request is
 * not a rejection by the controller, and the record should say so.
 */
public enum DsarStatus {
    RECEIVED, VERIFIED, IN_PROGRESS, COMPLETED, REJECTED, CANCELLED;

    private static final Map<DsarStatus, Set<DsarStatus>> ALLOWED = Map.of(
            RECEIVED, EnumSet.of(VERIFIED, REJECTED),
            VERIFIED, EnumSet.of(IN_PROGRESS, REJECTED, CANCELLED),
            IN_PROGRESS, EnumSet.of(COMPLETED, REJECTED),
            COMPLETED, EnumSet.noneOf(DsarStatus.class),
            REJECTED, EnumSet.noneOf(DsarStatus.class),
            CANCELLED, EnumSet.noneOf(DsarStatus.class));

    public boolean canMoveTo(DsarStatus next) {
        return ALLOWED.get(this).contains(next);
    }

    public boolean isTerminal() {
        return ALLOWED.get(this).isEmpty();
    }
}
