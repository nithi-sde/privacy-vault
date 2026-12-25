package dev.nithish.privacyvault.auth;

/**
 * Every refresh failure (unknown, malformed, expired, reused, user disabled) looks the same to the client:
 * a generic 401. The reason is only ever visible in the server log.
 */
public class InvalidRefreshTokenException extends RuntimeException {
    public InvalidRefreshTokenException() {
        super("Invalid refresh token");
    }
}
