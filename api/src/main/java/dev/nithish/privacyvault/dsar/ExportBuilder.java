package dev.nithish.privacyvault.dsar;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import dev.nithish.privacyvault.auth.UserRepository;
import dev.nithish.privacyvault.consent.ConsentService;
import dev.nithish.privacyvault.crypto.PiiValue;
import dev.nithish.privacyvault.session.SessionService;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.Function;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import org.springframework.stereotype.Component;

/**
 * FR-6.4: the data subject's data as a ZIP of JSON files (machine-readable, Art. 20 portability):
 *   README.txt, profile.json, consents.json, sessions.json, requests.json, audit.json
 * Built in memory; the data is small (no uploads in this system).
 */
@Component
public class ExportBuilder {

    /** Extra sections contributed by other modules (the audit log adds audit.json). */
    public interface Section {
        String fileName();

        Object data(UUID userId);
    }

    private final UserRepository users;
    private final ConsentService consents;
    private final SessionService sessions;
    private final DsarRepository requests;
    private final List<Section> sections;
    private final ObjectMapper json;

    public ExportBuilder(UserRepository users, ConsentService consents, SessionService sessions,
            DsarRepository requests, List<Section> sections, ObjectMapper json) {
        this.users = users;
        this.consents = consents;
        this.sessions = sessions;
        this.requests = requests;
        this.sections = sections;
        this.json = json.copy().enable(SerializationFeature.INDENT_OUTPUT);
    }

    public byte[] build(UUID userId, Instant now) {
        var user = users.findById(userId).orElseThrow(DsarNotFoundException::new);
        Map<String, Object> profile = new LinkedHashMap<>();
        profile.put("id", user.getId());
        profile.put("githubId", user.getGithubId());
        profile.put("email", plain(user.getEmail()));
        profile.put("name", plain(user.getName()));
        profile.put("role", user.getRole());
        profile.put("status", user.getStatus());
        profile.put("createdAt", user.getCreatedAt());
        profile.put("lastActiveAt", user.getLastActiveAt());

        var sessionRows = sessions.list(userId).stream().map(s -> Map.of(
                "device", s.device(), "ipTruncated", s.ipTrunc(), "createdAt", s.createdAt(),
                "lastSeenAt", s.lastSeenAt())).toList();
        var requestRows = requests.findByUserIdOrderByReceivedAtDesc(userId).stream()
                .map((Function<DsarRequest, Object>) DsarController.DsarView::of).toList();

        var out = new ByteArrayOutputStream();
        try (var zip = new ZipOutputStream(out, StandardCharsets.UTF_8)) {
            put(zip, "README.txt", readme(now).getBytes(StandardCharsets.UTF_8));
            put(zip, "profile.json", json.writeValueAsBytes(profile));
            put(zip, "consents.json", json.writeValueAsBytes(consents.history(userId)));
            put(zip, "sessions.json", json.writeValueAsBytes(sessionRows));
            put(zip, "requests.json", json.writeValueAsBytes(requestRows));
            for (Section s : sections) {
                put(zip, s.fileName(), json.writeValueAsBytes(s.data(userId)));
            }
        } catch (IOException e) {
            throw new IllegalStateException("Could not build export", e);
        }
        return out.toByteArray();
    }

    private static void put(ZipOutputStream zip, String name, byte[] content) throws IOException {
        zip.putNextEntry(new ZipEntry(name));
        zip.write(content);
        zip.closeEntry();
    }

    private static String plain(PiiValue v) {
        return v == null ? null : v.value();
    }

    private static String readme(Instant now) {
        return """
                PrivacyVault - your personal data export
                Generated: %s (UTC)

                This archive answers your request under Art. 15 (right of access) and Art. 20 (data portability)
                of the GDPR. All files are JSON.

                profile.json   your account: identifiers, email and name (stored encrypted at rest), role, dates
                consents.json  every consent you gave or withdrew, with the policy version at that time
                sessions.json  your currently active sign-in sessions (device type, truncated IP address)
                requests.json  your data subject requests and their status
                audit.json     security and privacy events concerning your account

                IP addresses are stored only truncated (/24 for IPv4, /48 for IPv6).
                This download link worked once and expired 24 hours after it was created.
                """.formatted(now);
    }
}
