package dev.nithish.privacyvault.support;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;

/** A Clock tests can move forward (idle timeouts, 30-day deadlines, 7-day grace, 24 h export links). */
public class MutableClock extends Clock {

    /** Real time plus an offset, so time still flows (ordering works) but tests can jump ahead. */
    private volatile Duration offset = Duration.ZERO;

    public void advance(Duration d) {
        offset = offset.plus(d);
    }

    public void set(Instant instant) {
        offset = Duration.between(Instant.now(), instant);
    }

    /** Back to real time; call in @AfterEach of tests that moved the clock. */
    public void reset() {
        offset = Duration.ZERO;
    }

    @Override
    public ZoneId getZone() {
        return ZoneOffset.UTC;
    }

    @Override
    public Clock withZone(ZoneId zone) {
        return this;
    }

    @Override
    public Instant instant() {
        return Instant.now().plus(offset);
    }

    @TestConfiguration
    public static class Config {
        @Bean
        @Primary
        MutableClock testClock() {
            return new MutableClock();
        }
    }
}
