package dev.nithish.privacyvault.session;

/**
 * Turns a User-Agent into a coarse label like "Firefox on Windows" for the session list. The raw User-Agent
 * is never stored: it is a fingerprinting vector and the user only needs to recognise their device.
 */
public final class DeviceLabel {

    private DeviceLabel() {
    }

    public static String from(String userAgent) {
        if (userAgent == null || userAgent.isBlank()) {
            return "Unknown device";
        }
        String ua = userAgent.length() > 512 ? userAgent.substring(0, 512) : userAgent;
        return browser(ua) + " on " + os(ua);
    }

    private static String browser(String ua) {
        if (ua.contains("Edg/")) return "Edge";
        if (ua.contains("OPR/") || ua.contains("Opera")) return "Opera";
        if (ua.contains("Firefox/")) return "Firefox";
        if (ua.contains("Chrome/") || ua.contains("CriOS/")) return "Chrome";
        if (ua.contains("Safari/")) return "Safari";
        if (ua.startsWith("curl/")) return "curl";
        return "Unknown browser";
    }

    private static String os(String ua) {
        if (ua.contains("Windows")) return "Windows";
        if (ua.contains("iPhone") || ua.contains("iPad")) return "iOS";
        if (ua.contains("Mac OS X") || ua.contains("Macintosh")) return "macOS";
        if (ua.contains("Android")) return "Android";
        if (ua.contains("Linux")) return "Linux";
        return "unknown OS";
    }
}
