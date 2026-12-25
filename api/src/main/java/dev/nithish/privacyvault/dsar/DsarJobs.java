package dev.nithish.privacyvault.dsar;

import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/** Background processing. Disabled with pv.jobs.enabled=false (tests call the services directly). */
@Component
public class DsarJobs {

    private final ExportService exports;
    private final ErasureService erasure;

    public DsarJobs(ExportService exports, ErasureService erasure) {
        this.exports = exports;
        this.erasure = erasure;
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
