package dev.nithish.privacyvault.dsar;

/** 409: the user already has an open request of this type. */
public class DuplicateDsarException extends RuntimeException {
    public DuplicateDsarException() {
        super("You already have an open request of this type.");
    }
}
