package dev.nithish.privacyvault.retention;

import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/** Nightly retention (FR-7.3). Only scheduled when pv.jobs.enabled is not false (see SchedulingConfig). */
@Component
public class RetentionJobs {

    private final RetentionService retention;

    public RetentionJobs(RetentionService retention) {
        this.retention = retention;
    }

    /**
     * 02:30 UTC, plus once three minutes after startup: the free Render plan sleeps when idle and may miss the
     * nightly slot. Running it twice changes nothing (every rule is idempotent).
     */
    @Scheduled(cron = "0 30 2 * * *", zone = "UTC")
    @Scheduled(initialDelayString = "PT3M")
    public void nightly() {
        retention.runOnce();
    }
}
