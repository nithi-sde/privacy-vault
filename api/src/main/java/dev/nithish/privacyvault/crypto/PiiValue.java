package dev.nithish.privacyvault.crypto;

import java.util.UUID;

/**
 * A personal-data value together with its owner, whose data key encrypts it. Entities hold PII as PiiValue
 * and {@link PiiConverter} encrypts it on the way to the database (FR-5.1).
 *
 * toString() is masked so a PiiValue that slips into a log statement or exception prints "***" (FR-5.4).
 *
 * @param value plaintext, or null if the owner's key was shredded
 */
public record PiiValue(UUID ownerId, String value) {

    public static PiiValue of(UUID ownerId, String value) {
        return value == null ? null : new PiiValue(ownerId, value);
    }

    public static PiiValue shredded(UUID ownerId) {
        return new PiiValue(ownerId, null);
    }

    public boolean isShredded() {
        return value == null;
    }

    @Override
    public String toString() {
        return "PiiValue[***]";
    }
}
