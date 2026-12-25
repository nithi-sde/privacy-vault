package dev.nithish.privacyvault.crypto;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.assertThatCode;

import java.util.Base64;
import org.junit.jupiter.api.Test;

/** Startup must fail fast and clearly on a bad PV_MASTER_KEY / PV_HMAC_KEY, without echoing the value. */
class MasterKeyTest {

    @Test
    void acceptsExactly32Bytes() {
        assertThatCode(() -> MasterKey.fromBase64(Base64.getEncoder().encodeToString(new byte[32]), "PV_MASTER_KEY"))
                .doesNotThrowAnyException();
    }

    @Test
    void rejectsMissingShortLongAndNonBase64() {
        assertThatThrownBy(() -> MasterKey.fromBase64("", "PV_MASTER_KEY")).hasMessageContaining("not set");
        assertThatThrownBy(() -> MasterKey.fromBase64(null, "PV_MASTER_KEY")).hasMessageContaining("not set");
        assertThatThrownBy(() -> MasterKey.fromBase64(Base64.getEncoder().encodeToString(new byte[16]), "PV_MASTER_KEY"))
                .hasMessageContaining("exactly 32 bytes");
        assertThatThrownBy(() -> MasterKey.fromBase64(Base64.getEncoder().encodeToString(new byte[64]), "PV_HMAC_KEY"))
                .hasMessageContaining("PV_HMAC_KEY");
        assertThatThrownBy(() -> MasterKey.fromBase64("secret-value-!!", "PV_MASTER_KEY"))
                .hasMessageContaining("base64").hasMessageNotContaining("secret-value");
    }
}
