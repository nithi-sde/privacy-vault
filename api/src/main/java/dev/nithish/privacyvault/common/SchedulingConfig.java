package dev.nithish.privacyvault.common;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.annotation.EnableScheduling;

/** Scheduled jobs (exports, deletions, deadline flags, retention). Off in tests: pv.jobs.enabled=false. */
@Configuration
@EnableScheduling
@ConditionalOnProperty(name = "pv.jobs.enabled", havingValue = "true", matchIfMissing = true)
public class SchedulingConfig {
}
