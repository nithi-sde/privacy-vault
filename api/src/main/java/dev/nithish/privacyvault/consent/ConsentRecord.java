package dev.nithish.privacyvault.consent;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;
import org.hibernate.annotations.Immutable;

/**
 * FR-4.3. One grant or withdrawal. Immutable in Java (@Immutable: Hibernate never issues an UPDATE) and in the
 * database (triggers reject UPDATE/DELETE). No PII: user id, purpose id, version, boolean, source, time.
 */
@Entity
@Immutable
@Table(name = "consent_records")
public class ConsentRecord {

    @Id
    private UUID id;

    @Column(name = "user_id", nullable = false, updatable = false)
    private UUID userId;

    @Column(name = "purpose_id", nullable = false, updatable = false)
    private UUID purposeId;

    @Column(name = "policy_version", nullable = false, updatable = false)
    private String policyVersion;

    @Column(nullable = false, updatable = false)
    private boolean granted;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, updatable = false)
    private ConsentSource source;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    protected ConsentRecord() {
    }

    public ConsentRecord(UUID id, UUID userId, UUID purposeId, String policyVersion, boolean granted,
            ConsentSource source, Instant createdAt) {
        this.id = id;
        this.userId = userId;
        this.purposeId = purposeId;
        this.policyVersion = policyVersion;
        this.granted = granted;
        this.source = source;
        this.createdAt = createdAt;
    }

    public UUID getId() { return id; }
    public UUID getUserId() { return userId; }
    public UUID getPurposeId() { return purposeId; }
    public String getPolicyVersion() { return policyVersion; }
    public boolean isGranted() { return granted; }
    public ConsentSource getSource() { return source; }
    public Instant getCreatedAt() { return createdAt; }
}
