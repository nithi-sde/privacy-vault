package dev.nithish.privacyvault.consent;

/** Mapped to 404 by GlobalExceptionHandler. */
public class UnknownPurposeException extends RuntimeException {
    public UnknownPurposeException() {
        super("Unknown consent purpose");
    }
}
