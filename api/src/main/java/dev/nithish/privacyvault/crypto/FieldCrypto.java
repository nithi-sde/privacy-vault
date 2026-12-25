package dev.nithish.privacyvault.crypto;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.UUID;
import org.springframework.stereotype.Service;

/**
 * Encrypts one PII value for its owner (FR-5.1). Stored format, safe to keep in a TEXT column:
 *
 *   v1:{ownerUserId}:{base64(iv || ciphertext || tag)}
 *
 * The owner id says which data key to use (it is not secret: it is the row's own user id). The version prefix
 * allows a future algorithm or format change without guessing.
 */
@Service
public class FieldCrypto {

    private static final String VERSION = "v1";

    private final DataKeyService keys;

    public FieldCrypto(DataKeyService keys) {
        this.keys = keys;
    }

    public String encrypt(UUID ownerId, String plaintext) {
        byte[] ct = AesGcm.encrypt(keys.keyFor(ownerId), plaintext.getBytes(StandardCharsets.UTF_8), aad(ownerId));
        return VERSION + ":" + ownerId + ":" + Base64.getEncoder().encodeToString(ct);
    }

    /** @throws KeyShreddedException if the owner's key is gone; CryptoException if tampered or malformed */
    public String decrypt(String stored) {
        Parsed p = parse(stored);
        byte[] pt = AesGcm.decrypt(keys.keyFor(p.ownerId()), p.ciphertext(), aad(p.ownerId()));
        return new String(pt, StandardCharsets.UTF_8);
    }

    public static UUID ownerOf(String stored) {
        return parse(stored).ownerId();
    }

    /** Raw bytes (export ZIPs) for an owner. */
    public byte[] encryptBytes(UUID ownerId, byte[] plaintext) {
        return AesGcm.encrypt(keys.keyFor(ownerId), plaintext, aad(ownerId));
    }

    public byte[] decryptBytes(UUID ownerId, byte[] ciphertext) {
        return AesGcm.decrypt(keys.keyFor(ownerId), ciphertext, aad(ownerId));
    }

    private record Parsed(UUID ownerId, byte[] ciphertext) {
    }

    private static Parsed parse(String stored) {
        String[] parts = stored == null ? new String[0] : stored.split(":", 3);
        if (parts.length != 3 || !VERSION.equals(parts[0])) {
            throw new CryptoException("Unsupported ciphertext format", null);
        }
        try {
            return new Parsed(UUID.fromString(parts[1]), Base64.getDecoder().decode(parts[2]));
        } catch (IllegalArgumentException e) {
            throw new CryptoException("Malformed ciphertext", null);
        }
    }

    private static byte[] aad(UUID ownerId) {
        return ("pv:pii:" + ownerId).getBytes(StandardCharsets.UTF_8);
    }
}
