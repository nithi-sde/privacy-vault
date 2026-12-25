package dev.nithish.privacyvault.dsar;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;

/** FR-6.4. Encrypted export ZIP; available for one download within 24 hours. */
@Entity
@Table(name = "export_files")
public class ExportFile {

    public static final Duration AVAILABLE_FOR = Duration.ofHours(24);

    @Id
    private UUID id;

    @Column(name = "request_id", nullable = false, updatable = false)
    private UUID requestId;

    @Column(name = "user_id")
    private UUID userId;

    /** AES-GCM ciphertext of the ZIP under the user's data key; null once downloaded or expired. */
    @Column(name = "content_enc")
    private byte[] contentEnc;

    @Column(name = "size_bytes", nullable = false)
    private int sizeBytes;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "expires_at", nullable = false, updatable = false)
    private Instant expiresAt;

    @Column(name = "downloaded_at")
    private Instant downloadedAt;

    protected ExportFile() {
    }

    public ExportFile(UUID requestId, UUID userId, byte[] contentEnc, int sizeBytes, Instant now) {
        this.id = UUID.randomUUID();
        this.requestId = requestId;
        this.userId = userId;
        this.contentEnc = contentEnc;
        this.sizeBytes = sizeBytes;
        this.createdAt = now;
        this.expiresAt = now.plus(AVAILABLE_FOR);
    }

    public boolean isAvailable(Instant now) {
        return downloadedAt == null && contentEnc != null && now.isBefore(expiresAt);
    }

    public UUID getId() { return id; }
    public UUID getRequestId() { return requestId; }
    public UUID getUserId() { return userId; }
    public byte[] getContentEnc() { return contentEnc; }
    public int getSizeBytes() { return sizeBytes; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getExpiresAt() { return expiresAt; }
    public Instant getDownloadedAt() { return downloadedAt; }
}
