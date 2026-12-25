package dev.nithish.privacyvault.dsar;

import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/** Background processing. Disabled with pv.jobs.enabled=false (tests call the services directly). */
@Component
public class DsarJobs {

    private final ExportService exports;
    private final ErasureService erasure;
    private final DeadlineService deadlines;

    public DsarJobs(ExportService exports, ErasureService erasure, DeadlineService deadlines) {
        this.exports = exports;
        this.erasure = erasure;
        this.deadlines = deadlines;
    }

    /**
     * FR-7.1, daily at 06:00 UTC, plus once two minutes after startup: the free Render plan sleeps when idle, so
     * a fixed time may be missed. Running it again is harmless (each alert is raised only once).
     */
    @Scheduled(cron = "0 0 6 * * *", zone = "UTC")
    @Scheduled(initialDelayString = "PT2M")
    public void flagDeadlines() {
        deadlines.flagDue();
    }

    /** FR-6.5: deletions whose 7-day grace period is over. Every 10 minutes is plenty for a 7-day window. */
    @Scheduled(fixedDelayString = "${pv.jobs.erasure-delay:PT10M}", initialDelayString = "PT1M")
    public void executeDeletions() {
        erasure.executeDue();
    }

    @Scheduled(fixedDelayString = "${pv.jobs.export-delay:PT1M}", initialDelayString = "PT30S")
    public void buildExports() {
        exports.processPending();
    }
}
