package dev.nithish.privacyvault.dsar;

import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/** Background processing. Disabled with pv.jobs.enabled=false (tests call the services directly). */
@Component
public class DsarJobs {

    private final ExportService exports;

    public DsarJobs(ExportService exports) {
        this.exports = exports;
    }

    @Scheduled(fixedDelayString = "${pv.jobs.export-delay:PT1M}", initialDelayString = "PT30S")
    public void buildExports() {
        exports.processPending();
    }
}
