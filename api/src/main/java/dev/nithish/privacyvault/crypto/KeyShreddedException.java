package dev.nithish.privacyvault.crypto;

/** The owner's data key no longer exists (crypto-shredded, FR-5.5): the value is gone for good. */
public class KeyShreddedException extends CryptoException {
    public KeyShreddedException() {
        super("Data key not found (shredded)", null);
    }
}
