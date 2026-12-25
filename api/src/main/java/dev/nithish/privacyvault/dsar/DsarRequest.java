package dev.nithish.privacyvault.dsar;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import jakarta.persistence.Version;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;

/** One data subject request. All state changes go through {@link #moveTo}, which enforces the state machine. */
@Entity
@Table(name = "dsar_requests")
public class DsarRequest {

    /** Art. 12(3): answer within one month. 30 days is the conservative reading. */
    public static final Duration DEADLINE = Duration.ofDays(30);
    /** FR-6.5: deletions wait 7 days and can be cancelled meanwhile. */
    public static final Duration DELETION_GRACE = Duration.ofDays(7);

    @Id
    private UUID id;

    @Column(name = "user_id")
    private UUID userId;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, updatable = false)
    private DsarType type;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private DsarStatus status;

    @Column(name = "received_at", nullable = false, updatable = false)
    private Instant receivedAt;

    @Column(name = "due_at", nullable = false, updatable = false)
    private Instant dueAt;

    @Column(name = "verified_at")
    private Instant verifiedAt;

    @Column(name = "completed_at")
    private Instant completedAt;

    @Column(name = "execute_after")
    private Instant executeAfter;

    @Column(length = 500)
    private String reason;

    /**
     * Highest deadline alert already raised (FR-7.1). Written only by {@link DeadlineService}'s bulk updates,
     * never by saving the entity, so an admin action on a stale copy cannot reset it.
     */
    @Enumerated(EnumType.STRING)
    @Column(name = "deadline_alert", insertable = false, updatable = false)
    private DeadlineFlag deadlineAlert;

    @Version
    private long version;

    protected DsarRequest() {
    }

    public static DsarRequest received(UUID userId, DsarType type, Instant now) {
        var r = new DsarRequest();
        r.id = UUID.randomUUID();
        r.userId = userId;
        r.type = type;
        r.status = DsarStatus.RECEIVED;
        r.receivedAt = now;
        r.dueAt = now.plus(DEADLINE);
        return r;
    }

    /** @throws IllegalDsarTransitionException if the state machine does not allow it */
    public void moveTo(DsarStatus next, Instant now) {
        if (!status.canMoveTo(next)) {
            throw new IllegalDsarTransitionException();
        }
        status = next;
        switch (next) {
            case VERIFIED -> {
                verifiedAt = now;
                if (type == DsarType.DELETION) {
                    executeAfter = now.plus(DELETION_GRACE);
                }
            }
            case COMPLETED, REJECTED, CANCELLED -> completedAt = now;
            default -> { }
        }
    }

    /** Erasure: the request record stays, but no longer points at the (deleted) person. */
    public void detachSubject() {
        this.userId = null;
    }

    public void reject(String reason, Instant now) {
        moveTo(DsarStatus.REJECTED, now);
        this.reason = reason;
    }

    public UUID getId() { return id; }
    public UUID getUserId() { return userId; }
    public DsarType getType() { return type; }
    public DsarStatus getStatus() { return status; }
    public Instant getReceivedAt() { return receivedAt; }
    public Instant getDueAt() { return dueAt; }
    public Instant getVerifiedAt() { return verifiedAt; }
    public Instant getCompletedAt() { return completedAt; }
    public Instant getExecuteAfter() { return executeAfter; }
    public String getReason() { return reason; }
    public DeadlineFlag getDeadlineAlert() { return deadlineAlert; }
}
