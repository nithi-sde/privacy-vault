package dev.nithish.privacyvault.crypto;

/** Never carries key material or plaintext in its message. */
public class CryptoException extends RuntimeException {
    public CryptoException(String message, Throwable cause) {
        super(message, cause);
    }
}
