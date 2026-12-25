package dev.nithish.privacyvault.auth;

import dev.nithish.privacyvault.crypto.PiiConverter;
import dev.nithish.privacyvault.crypto.PiiValue;
import jakarta.persistence.Column;
import jakarta.persistence.Convert;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

/**
 * Row of the users table. Email and name are PiiValue fields encrypted by PiiConverter with the user's own
 * data key (FR-1.2, FR-5.1); email_hmac allows lookup by email without plaintext (FR-5.3).
 * Never expose this entity from a controller.
 */
@Entity
@Table(name = "users")
// Write only changed columns. Without this, every login (last_active_at) would re-encrypt email/name with a
// fresh IV: needless crypto work and churn in the encrypted columns.
@org.hibernate.annotations.DynamicUpdate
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

    @Column(name = "email_hmac", length = 64)
    private String emailHmac;

    @Convert(converter = PiiConverter.class)
    @Column(name = "email_enc")
    private PiiValue email;

    @Convert(converter = PiiConverter.class)
    @Column(name = "name_enc")
    private PiiValue name;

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

    public String getEmailHmac() { return emailHmac; }
    public PiiValue getEmail() { return email; }
    public PiiValue getName() { return name; }

    public void touch(Instant now) {
        this.lastActiveAt = now;
    }

    /** Sync from GitHub on login. The owner's data key must exist before the flush. */
    public void updateProfile(String email, String emailHmac, String name) {
        // Only replace changed values: an unchanged value keeps its existing ciphertext instead of being
        // re-encrypted (new IV, new row version) on every login.
        if (!java.util.Objects.equals(plain(this.email), email)) {
            this.email = PiiValue.of(id, email);
            this.emailHmac = emailHmac;
        }
        if (!java.util.Objects.equals(plain(this.name), name)) {
            this.name = PiiValue.of(id, name);
        }
    }

    private static String plain(PiiValue v) {
        return v == null ? null : v.value();
    }

    public void changeRole(Role role) {
        this.role = role;
    }
}
