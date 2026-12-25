package dev.nithish.privacyvault.dsar;

/** 410 Gone: already downloaded, expired (24 h) or not available. */
public class ExportGoneException extends RuntimeException {
    public ExportGoneException() {
        super("This export is no longer available. Exports can be downloaded once within 24 hours.");
    }
}
