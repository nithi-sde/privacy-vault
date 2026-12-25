package dev.nithish.privacyvault.dsar;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface ExportFileRepository extends JpaRepository<ExportFile, UUID> {

    Optional<ExportFile> findByRequestId(UUID requestId);

    /**
     * One-time download, atomically: exactly one caller gets 1 (and the content is wiped in the same statement);
     * a parallel or later second download gets 0.
     */
    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("update ExportFile f set f.downloadedAt = :now, f.contentEnc = null "
            + "where f.id = :id and f.downloadedAt is null and f.contentEnc is not null and f.expiresAt > :now")
    int claimDownload(@Param("id") UUID id, @Param("now") Instant now);

    /** Retention: wipe content of expired, never-downloaded exports. */
    @Modifying
    @Query("update ExportFile f set f.contentEnc = null where f.contentEnc is not null and f.expiresAt <= :now")
    int wipeExpired(@Param("now") Instant now);
}
