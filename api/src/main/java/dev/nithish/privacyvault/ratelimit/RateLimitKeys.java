package dev.nithish.privacyvault.ratelimit;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

/**
 * Bucket keys never contain a raw IP: it is hashed, so a Redis dump does not list client addresses.
 * (A hash of an IPv4 address can be brute-forced; the point is that the keys live at most one minute and are
 * not a log of visitors, not that the hash is secret.)
 */
public final class RateLimitKeys {

    private RateLimitKeys() {
    }

    public static String ip(String ip) {
        return "ip:" + sha256(ip).substring(0, 32);
    }

    private static String sha256(String s) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(s.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
