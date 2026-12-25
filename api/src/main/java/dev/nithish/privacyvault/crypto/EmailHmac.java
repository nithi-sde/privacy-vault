package dev.nithish.privacyvault.crypto;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.HexFormat;
import java.util.Locale;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * FR-5.3. Deterministic keyed hash so an email can be looked up without storing it in plaintext. A plain
 * SHA-256 of an email is reversible by guessing; without PV_HMAC_KEY this HMAC is not. Also used for the
 * erasure tombstone's user reference (no PII, but lets a restored backup be re-checked).
 */
public final class EmailHmac {

    private final SecretKeySpec key;

    public EmailHmac(byte[] key) {
        this.key = new SecretKeySpec(key, "HmacSHA256");
    }

    /** Normalised (trimmed, lower-case) so lookups are case-insensitive. */
    public String ofEmail(String email) {
        return hmac("email:" + email.trim().toLowerCase(Locale.ROOT));
    }

    public String of(String purpose, String value) {
        return hmac(purpose + ":" + value);
    }

    private String hmac(String input) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(key);
            return HexFormat.of().formatHex(mac.doFinal(input.getBytes(StandardCharsets.UTF_8)));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HMAC unavailable", e);
        }
    }
}
