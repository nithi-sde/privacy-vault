package dev.nithish.privacyvault.crypto;

import java.util.Base64;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

/**
 * The key-encryption key from PV_MASTER_KEY (base64 of 32 random bytes). It only ever wraps per-user data keys;
 * it never encrypts personal data directly, so rotating it means re-wrapping small keys, not re-encrypting data.
 */
public final class MasterKey {

    private final SecretKey key;

    private MasterKey(SecretKey key) {
        this.key = key;
    }

    public static MasterKey fromBase64(String value, String name) {
        return new MasterKey(new SecretKeySpec(decode32(value, name), "AES"));
    }

    /** Shared validation for PV_MASTER_KEY and PV_HMAC_KEY: present, base64, exactly/at least 32 bytes. */
    static byte[] decode32(String value, String name) {
        if (value == null || value.isBlank()) {
            throw new IllegalStateException(name + " is not set. Generate one: openssl rand -base64 32");
        }
        byte[] bytes;
        try {
            bytes = Base64.getDecoder().decode(value.trim());
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException(name + " is not valid base64.");
        }
        if (bytes.length != 32) {
            throw new IllegalStateException(name + " must decode to exactly 32 bytes (got " + bytes.length + ").");
        }
        return bytes;
    }

    SecretKey secretKey() {
        return key;
    }
}
