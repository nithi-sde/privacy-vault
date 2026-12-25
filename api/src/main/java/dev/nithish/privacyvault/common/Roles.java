package dev.nithish.privacyvault.common;

/** @PreAuthorize expressions in one place, so an endpoint's rule is a readable name. */
public final class Roles {

    /** Any signed-in user, admins included (their own data). */
    public static final String ANY_USER = "hasAnyRole('USER','PRIVACY_ADMIN','SUPER_ADMIN')";

    /** Processes DSARs, reads the audit log. */
    public static final String ADMIN = "hasAnyRole('PRIVACY_ADMIN','SUPER_ADMIN')";

    private Roles() {
    }
}
