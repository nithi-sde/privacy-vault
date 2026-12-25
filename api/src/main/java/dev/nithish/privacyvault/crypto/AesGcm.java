package dev.nithish.privacyvault.crypto;

import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * AES-256-GCM (FR-5.1). Output is IV (12 bytes, random per value) || ciphertext || 128-bit tag.
 *
 * GCM gives confidentiality and integrity: a modified ciphertext, a wrong key or a wrong AAD all fail to decrypt
 * instead of yielding garbage. The AAD binds a value to its owner, so ciphertext copied from user A's row
 * into user B's row does not decrypt.
 *
 * A random 96-bit IV per value is safe far below 2^32 encryptions per key; per-user keys keep each key's
 * count tiny.
 */
public final class AesGcm {

    private static final int IV_BYTES = 12;
    private static final int TAG_BITS = 128;
    private static final SecureRandom RANDOM = new SecureRandom();

    private AesGcm() {
    }

    public static byte[] encrypt(SecretKey key, byte[] plaintext, byte[] aad) {
        try {
            byte[] iv = new byte[IV_BYTES];
            RANDOM.nextBytes(iv);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, iv));
            cipher.updateAAD(aad);
            byte[] ct = cipher.doFinal(plaintext);
            return ByteBuffer.allocate(iv.length + ct.length).put(iv).put(ct).array();
        } catch (GeneralSecurityException e) {
            throw new CryptoException("Encryption failed", e);
        }
    }

    public static byte[] decrypt(SecretKey key, byte[] ivAndCiphertext, byte[] aad) {
        if (ivAndCiphertext == null || ivAndCiphertext.length < IV_BYTES + TAG_BITS / 8) {
            throw new CryptoException("Ciphertext too short", null);
        }
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, ivAndCiphertext, 0, IV_BYTES));
            cipher.updateAAD(aad);
            return cipher.doFinal(ivAndCiphertext, IV_BYTES, ivAndCiphertext.length - IV_BYTES);
        } catch (GeneralSecurityException e) { // includes AEADBadTagException: tampered, wrong key or wrong AAD
            throw new CryptoException("Decryption failed", e);
        }
    }
}
