package dev.nithish.privacyvault.retention;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.autoconfigure.validation.ValidationAutoConfiguration;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

/** FR-7.2: the retention rules come from config, and a bad value stops startup instead of deleting data. */
class RetentionPropertiesTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(ValidationAutoConfiguration.class))
            .withUserConfiguration(RetentionConfig.class);

    private static final String[] VALID = {
        "pv.retention.refresh-tokens-after-expiry=P30D",
        "pv.retention.export-files-after-expiry=P90D",
        "pv.retention.audit-log=P365D",
        "pv.retention.closed-requests=P1095D"
    };

    @Test
    void validRulesAreBound() {
        runner.withPropertyValues(VALID).run(ctx -> {
            assertThat(ctx).hasNotFailed();
            var rules = ctx.getBean(RetentionProperties.class);
            assertThat(rules.auditLog()).isEqualTo(Duration.ofDays(365));
            assertThat(rules.closedRequests()).isEqualTo(Duration.ofDays(1095));
        });
    }

    @Test
    void aZeroDurationFailsStartup() {
        runner.withPropertyValues(VALID).withPropertyValues("pv.retention.audit-log=P0D")
                .run(ctx -> assertThat(ctx).hasFailed());
    }

    @Test
    void aNegativeDurationFailsStartup() {
        runner.withPropertyValues(VALID).withPropertyValues("pv.retention.refresh-tokens-after-expiry=-P1D")
                .run(ctx -> assertThat(ctx).hasFailed());
    }

    @Test
    void aMissingRuleFailsStartup() {
        runner.withPropertyValues(VALID[0], VALID[1], VALID[2]).run(ctx -> assertThat(ctx).hasFailed());
    }

    @Test
    void theShippedApplicationYmlHasAllRules() throws Exception {
        String yml = new String(getClass().getResourceAsStream("/application.yml").readAllBytes());
        assertThat(yml).contains("refresh-tokens-after-expiry:", "export-files-after-expiry:", "audit-log:",
                "closed-requests:");
    }
}
