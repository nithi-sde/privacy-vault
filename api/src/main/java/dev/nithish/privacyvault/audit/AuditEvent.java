package dev.nithish.privacyvault.audit;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;
import org.hibernate.annotations.Immutable;

/** FR-8.2. Immutable in Java and in the database (triggers). */
@Entity
@Immutable
@Table(name = "audit_log")
public class AuditEvent {

    @Id
    private UUID id;

    @Column(nullable = false, updatable = false)
    private Instant ts;

    @Column(name = "actor_id", updatable = false)
    private UUID actorId;

    @Column(name = "subject_id", updatable = false)
    private UUID subjectId;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, updatable = false, length = 40)
    private AuditAction action;

    @Column(updatable = false, length = 100)
    private String target;

    @Column(name = "ip_trunc", updatable = false, length = 45)
    private String ipTrunc;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, updatable = false, length = 10)
    private AuditResult result;

    protected AuditEvent() {
    }

    public AuditEvent(Instant ts, UUID actorId, UUID subjectId, AuditAction action, String target, String ipTrunc,
            AuditResult result) {
        this.id = UUID.randomUUID();
        this.ts = ts;
        this.actorId = actorId;
        this.subjectId = subjectId;
        this.action = action;
        this.target = target;
        this.ipTrunc = ipTrunc;
        this.result = result;
    }

    public UUID getId() { return id; }
    public Instant getTs() { return ts; }
    public UUID getActorId() { return actorId; }
    public UUID getSubjectId() { return subjectId; }
    public AuditAction getAction() { return action; }
    public String getTarget() { return target; }
    public String getIpTrunc() { return ipTrunc; }
    public AuditResult getResult() { return result; }
}
