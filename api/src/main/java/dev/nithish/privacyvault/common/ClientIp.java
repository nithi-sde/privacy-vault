package dev.nithish.privacyvault.common;

import jakarta.servlet.http.HttpServletRequest;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.regex.Pattern;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

/**
 * Client IPs are personal data, so only truncated forms are stored (data minimisation, FR-2.1, FR-8.2):
 * IPv4 keeps the /24 (203.0.113.0), IPv6 the /48 (2001:db8:1::). Enough to tell "same network" apart in
 * a session list or an audit trail, not enough to single out a household.
 *
 * The full IP is used only transiently, as a rate-limit key, and is never written anywhere.
 */
public final class ClientIp {

    /** Only literal addresses; anything else must never reach InetAddress (it would trigger a DNS lookup). */
    private static final Pattern LITERAL = Pattern.compile("[0-9A-Fa-f:.%]{2,64}");

    private ClientIp() {
    }

    /** Full address as Tomcat resolved it (X-Forwarded-For is honoured only from trusted proxies). */
    public static String full(HttpServletRequest request) {
        String ip = request.getRemoteAddr();
        return ip == null ? "unknown" : ip;
    }

    public static String truncated(HttpServletRequest request) {
        return truncate(request.getRemoteAddr());
    }

    /** Truncated IP of the request being handled on this thread, or null outside a request (e.g. a job). */
    public static String currentTruncated() {
        if (RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes a) {
            return truncated(a.getRequest());
        }
        return null;
    }

    public static String truncate(String ip) {
        if (ip == null || !LITERAL.matcher(ip).matches()) {
            return "unknown";
        }
        try {
            byte[] b = InetAddress.getByName(ip.contains("%") ? ip.substring(0, ip.indexOf('%')) : ip).getAddress();
            if (b.length == 4) {
                return (b[0] & 0xff) + "." + (b[1] & 0xff) + "." + (b[2] & 0xff) + ".0";
            }
            return String.format("%x:%x:%x::", ((b[0] & 0xff) << 8) | (b[1] & 0xff),
                    ((b[2] & 0xff) << 8) | (b[3] & 0xff), ((b[4] & 0xff) << 8) | (b[5] & 0xff));
        } catch (UnknownHostException e) {
            return "unknown";
        }
    }
}
