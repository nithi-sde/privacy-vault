package dev.nithish.privacyvault.dsar;

/** 404: unknown id, or someone else's request (deliberately indistinguishable). */
public class DsarNotFoundException extends RuntimeException {
    public DsarNotFoundException() {
        super("Request not found.");
    }
}
