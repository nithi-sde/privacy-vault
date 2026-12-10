package dev.nithish.privacyvault.auth;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

/**
 * Row of the users table. Email/name columns exist but are deliberately NOT mapped yet: they will be
 * mapped with AES-GCM converters on Days 10-11, so no plaintext PII is ever stored.
 * Never expose this entity from a controller.
 */
@Entity
@Table(name = "users")
public class UserAccount {

    @Id
    private UUID id;

    @Column(name = "github_id", nullable = false, unique = true, updatable = false)
    private long githubId;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private Role role;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private UserStatus status;

    @Column(name = "last_active_at")
    private Instant lastActiveAt;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    protected UserAccount() {
    }

    public UserAccount(UUID id, long githubId, Role role, UserStatus status, Instant now) {
        this.id = id;
        this.githubId = githubId;
        this.role = role;
        this.status = status;
        this.createdAt = now;
        this.lastActiveAt = now;
    }

    public UUID getId() { return id; }
    public long getGithubId() { return githubId; }
    public Role getRole() { return role; }
    public UserStatus getStatus() { return status; }
    public Instant getLastActiveAt() { return lastActiveAt; }
    public Instant getCreatedAt() { return createdAt; }

    public void touch(Instant now) {
        this.lastActiveAt = now;
    }
}
