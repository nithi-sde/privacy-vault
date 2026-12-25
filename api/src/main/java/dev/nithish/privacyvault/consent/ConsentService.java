package dev.nithish.privacyvault.consent;

import java.time.Clock;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Collectors;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * FR-4.2, 4.3, 4.5. Granting and withdrawing are the same single call (Art. 7(3): withdrawing must be as easy as
 * giving consent). Every call inserts a record; nothing is ever updated. No record = not granted (opt-in).
 */
@Service
public class ConsentService {

    /** Current state of one purpose for one user. */
    public record ConsentState(String purpose, String description, String currentPolicyVersion, boolean granted,
            String grantedPolicyVersion, Instant since) {
    }

    public record HistoryEntry(UUID id, String purpose, String policyVersion, boolean granted, ConsentSource source,
            Instant at) {
    }

    private final ConsentPurposeRepository purposes;
    private final ConsentRecordRepository records;
    private final Clock clock;

    public ConsentService(ConsentPurposeRepository purposes, ConsentRecordRepository records, Clock clock) {
        this.purposes = purposes;
        this.records = records;
        this.clock = clock;
    }

    @Transactional(readOnly = true)
    public List<ConsentPurpose> activePurposes() {
        return purposes.findByActiveTrueOrderByCode();
    }

    @Transactional(readOnly = true)
    public List<ConsentState> currentState(UUID userId) {
        Map<UUID, ConsentRecord> latest = new HashMap<>();
        for (ConsentRecord r : records.findByUserIdOrderByCreatedAtDesc(userId)) {
            latest.putIfAbsent(r.getPurposeId(), r); // list is newest first
        }
        return purposes.findByActiveTrueOrderByCode().stream().map(p -> {
            ConsentRecord r = latest.get(p.getId());
            return r == null
                    ? new ConsentState(p.getCode(), p.getDescription(), p.getPolicyVersion(), false, null, null)
                    : new ConsentState(p.getCode(), p.getDescription(), p.getPolicyVersion(), r.isGranted(),
                            r.getPolicyVersion(), r.getCreatedAt());
        }).toList();
    }

    /** @throws UnknownPurposeException if the purpose does not exist or is inactive */
    @Transactional
    public ConsentRecord record(UUID userId, String purposeCode, boolean granted, ConsentSource source) {
        ConsentPurpose p = purposes.findByCodeAndActiveTrue(purposeCode).orElseThrow(UnknownPurposeException::new);
        return records.save(new ConsentRecord(UUID.randomUUID(), userId, p.getId(), p.getPolicyVersion(), granted,
                source, clock.instant()));
    }

    @Transactional(readOnly = true)
    public List<HistoryEntry> history(UUID userId) {
        Map<UUID, String> codes = purposes.findAll().stream()
                .collect(Collectors.toMap(ConsentPurpose::getId, ConsentPurpose::getCode));
        return records.findByUserIdOrderByCreatedAtDesc(userId).stream()
                .map(r -> new HistoryEntry(r.getId(), codes.getOrDefault(r.getPurposeId(), "unknown"),
                        r.getPolicyVersion(), r.isGranted(), r.getSource(), r.getCreatedAt()))
                .toList();
    }

    @Transactional(readOnly = true)
    public String purposeCode(UUID purposeId) {
        return purposes.findById(purposeId).map(ConsentPurpose::getCode).orElse("unknown");
    }
}
