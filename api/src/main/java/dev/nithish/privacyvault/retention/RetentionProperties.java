package dev.nithish.privacyvault.retention;

import jakarta.validation.constraints.NotNull;
import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

/**
 * FR-7.2 retention rules (v1: config file; an admin UI is v2). Each value is how long data is kept, as an
 * ISO-8601 duration (P30D = 30 days). A missing, zero or negative value stops the application from starting:
 * a typo must never turn into "delete everything now".
 *
 * Not covered here, on purpose:
 *   consent records  proof of consent (Art. 7(1)) for as long as the account exists; removed by erasure (FR-6.5)
 *   sessions         expire by themselves in Redis (idle 30 min, absolute 7 days)
 *   export content   wiped as soon as its 24-hour link expires (FR-6.4), independent of these settings
 *
 * @param refreshTokensAfterExpiry   refresh-token hashes, counted from their expiry (kept for incident analysis)
 * @param exportFilesAfterExpiry     export metadata rows (the content is already wiped), counted from expiry
 * @param auditLog                   audit entries, counted from their timestamp
 * @param closedRequests             completed, rejected or cancelled DSARs with their tombstones, counted from
 *                                   when they were closed (proof that a request was handled, Art. 5(2))
 */
@Validated
@ConfigurationProperties(prefix = "pv.retention")
public record RetentionProperties(
        @NotNull Duration refreshTokensAfterExpiry,
        @NotNull Duration exportFilesAfterExpiry,
        @NotNull Duration auditLog,
        @NotNull Duration closedRequests) {

    public RetentionProperties {
        requirePositive("refresh-tokens-after-expiry", refreshTokensAfterExpiry);
        requirePositive("export-files-after-expiry", exportFilesAfterExpiry);
        requirePositive("audit-log", auditLog);
        requirePositive("closed-requests", closedRequests);
    }

    private static void requirePositive(String name, Duration value) {
        if (value != null && (value.isZero() || value.isNegative())) {
            throw new IllegalArgumentException("pv.retention." + name + " must be a positive duration");
        }
    }
}
