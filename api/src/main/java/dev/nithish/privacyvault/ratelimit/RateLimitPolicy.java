package dev.nithish.privacyvault.ratelimit;

import dev.nithish.privacyvault.ratelimit.RateLimiter.Limit;
import java.time.Duration;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/** Security rule 4 / FR-3.1, 3.2. Defaults are the required values; properties exist only so tests can change them. */
@Component
public class RateLimitPolicy {

    private final Limit global;
    private final Limit login;
    private final Limit refresh;
    private final Limit dsarCreate;

    public RateLimitPolicy(
            @Value("${pv.ratelimit.global-per-minute:100}") long globalPerMinute,
            @Value("${pv.ratelimit.login-per-minute:10}") long loginPerMinute,
            @Value("${pv.ratelimit.refresh-per-minute:20}") long refreshPerMinute,
            @Value("${pv.ratelimit.dsar-per-day:3}") long dsarPerDay) {
        this.global = new Limit("global", globalPerMinute, Duration.ofMinutes(1));
        this.login = new Limit("login", loginPerMinute, Duration.ofMinutes(1));
        this.refresh = new Limit("refresh", refreshPerMinute, Duration.ofMinutes(1));
        this.dsarCreate = new Limit("dsar", dsarPerDay, Duration.ofDays(1));
    }

    /** 100 requests/min per IP, every route. */
    public Limit global() {
        return global;
    }

    /** 10 login starts/min per IP. */
    public Limit login() {
        return login;
    }

    /** 20 refreshes/min per session. */
    public Limit refresh() {
        return refresh;
    }

    /** 3 data-subject requests/day per user. */
    public Limit dsarCreate() {
        return dsarCreate;
    }
}
