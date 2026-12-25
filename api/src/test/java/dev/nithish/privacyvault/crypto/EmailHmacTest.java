package dev.nithish.privacyvault.crypto;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

/** FR-5.3. */
class EmailHmacTest {

    final EmailHmac hmac = new EmailHmac(new byte[32]);

    @Test
    void deterministicCaseInsensitiveAndKeyed() {
        assertThat(hmac.ofEmail(" Alice@Example.com ")).isEqualTo(hmac.ofEmail("alice@example.com")).hasSize(64)
                .doesNotContain("alice");
        assertThat(hmac.ofEmail("alice@example.com")).isNotEqualTo(hmac.ofEmail("bob@example.com"));
        byte[] other = new byte[32];
        other[0] = 1;
        assertThat(new EmailHmac(other).ofEmail("alice@example.com")).isNotEqualTo(hmac.ofEmail("alice@example.com"));
    }

    @Test
    void purposesAreSeparated() {
        assertThat(hmac.of("email", "x")).isNotEqualTo(hmac.of("github", "x"));
    }
}
