package dev.nithish.privacyvault.consent;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.util.UUID;
import org.hibernate.annotations.Immutable;

/** FR-4.1. Seeded by Flyway in v1; read-only for the application. */
@Entity
@Immutable
@Table(name = "consent_purposes")
public class ConsentPurpose {

    @Id
    private UUID id;

    @Column(nullable = false, unique = true)
    private String code;

    @Column(nullable = false)
    private String description;

    @Column(name = "policy_version", nullable = false)
    private String policyVersion;

    @Column(nullable = false)
    private boolean active;

    protected ConsentPurpose() {
    }

    public UUID getId() { return id; }
    public String getCode() { return code; }
    public String getDescription() { return description; }
    public String getPolicyVersion() { return policyVersion; }
    public boolean isActive() { return active; }
}
