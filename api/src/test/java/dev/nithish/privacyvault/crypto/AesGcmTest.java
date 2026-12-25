package dev.nithish.privacyvault.crypto;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.Test;

/** FR-5.1: AES-256-GCM properties that matter for PII at rest. */
class AesGcmTest {

    static SecretKey newKey() {
        byte[] b = new byte[32];
        new SecureRandom().nextBytes(b);
        return new SecretKeySpec(b, "AES");
    }

    final SecretKey key = newKey();
    final byte[] aad = "pv:pii:owner".getBytes(StandardCharsets.UTF_8);
    final byte[] secret = "alice@example.com".getBytes(StandardCharsets.UTF_8);

    @Test
    void roundTripsAndTheOutputIsIvPlusCiphertextPlusTag() {
        byte[] ct = AesGcm.encrypt(key, secret, aad);
        assertThat(ct).hasSize(12 + secret.length + 16);
        assertThat(new String(ct, StandardCharsets.ISO_8859_1)).doesNotContain("alice");
        assertThat(AesGcm.decrypt(key, ct, aad)).isEqualTo(secret);
    }

    @Test
    void sameValueEncryptsDifferentlyEveryTime_randomIv() {
        byte[] a = AesGcm.encrypt(key, secret, aad);
        byte[] b = AesGcm.encrypt(key, secret, aad);
        assertThat(a).isNotEqualTo(b);
        assertThat(java.util.Arrays.copyOf(a, 12)).isNotEqualTo(java.util.Arrays.copyOf(b, 12));
    }

    @Test
    void anyModifiedByteIsDetected() {
        byte[] ct = AesGcm.encrypt(key, secret, aad);
        for (int i = 0; i < ct.length; i++) {
            byte[] tampered = ct.clone();
            tampered[i] ^= 0x01;
            int pos = i;
            assertThatThrownBy(() -> AesGcm.decrypt(key, tampered, aad)).as("byte %d", pos)
                    .isInstanceOf(CryptoException.class);
        }
    }

    @Test
    void wrongKeyOrWrongAadFails() {
        byte[] ct = AesGcm.encrypt(key, secret, aad);
        assertThatThrownBy(() -> AesGcm.decrypt(newKey(), ct, aad)).isInstanceOf(CryptoException.class);
        assertThatThrownBy(() -> AesGcm.decrypt(key, ct, "pv:pii:someone-else".getBytes(StandardCharsets.UTF_8)))
                .isInstanceOf(CryptoException.class);
        assertThatThrownBy(() -> AesGcm.decrypt(key, new byte[5], aad)).isInstanceOf(CryptoException.class);
    }

    @Test
    void exceptionMessagesNeverContainPlaintextOrKey() {
        byte[] ct = AesGcm.encrypt(key, secret, aad);
        ct[20] ^= 1;
        assertThatThrownBy(() -> AesGcm.decrypt(key, ct, aad))
                .hasMessageNotContaining("alice").hasMessage("Decryption failed");
    }
}
