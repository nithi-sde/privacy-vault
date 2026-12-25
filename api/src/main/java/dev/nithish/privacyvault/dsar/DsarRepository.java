package dev.nithish.privacyvault.dsar;

import java.time.Instant;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface DsarRepository extends JpaRepository<DsarRequest, UUID> {

    List<DsarRequest> findByUserIdOrderByReceivedAtDesc(UUID userId);

    /** Ownership is part of the query: another user's id simply finds nothing. */
    Optional<DsarRequest> findByIdAndUserId(UUID id, UUID userId);

    boolean existsByUserIdAndTypeAndStatusIn(UUID userId, DsarType type, Collection<DsarStatus> statuses);

    /** Admin queue, most urgent first (FR-9.2). */
    List<DsarRequest> findByStatusInOrderByDueAtAsc(Collection<DsarStatus> statuses);

    /** Deletions whose grace period is over (Day 16 job). */
    List<DsarRequest> findByTypeAndStatusAndExecuteAfterLessThanEqual(DsarType type, DsarStatus status, Instant now);

    List<DsarRequest> findByTypeAndStatus(DsarType type, DsarStatus status);
}
