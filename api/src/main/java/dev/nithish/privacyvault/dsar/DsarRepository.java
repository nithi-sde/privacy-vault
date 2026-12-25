package dev.nithish.privacyvault.dsar;

import java.time.Instant;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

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

    /** Open requests whose deadline is close or past (FR-7.1 daily job). */
    List<DsarRequest> findByStatusInAndDueAtLessThanEqual(Collection<DsarStatus> statuses, Instant limit);

    /**
     * Raise a deadline alert, compare-and-set style: only from "no alert yet" or from WARNING to OVERDUE, never
     * downwards and never twice. Returns 1 if this call raised it (then, and only then, it is audited).
     */
    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("update DsarRequest r set r.deadlineAlert = :flag where r.id = :id "
            + "and (r.deadlineAlert is null or (r.deadlineAlert = dev.nithish.privacyvault.dsar.DeadlineFlag.WARNING "
            + "and :flag = dev.nithish.privacyvault.dsar.DeadlineFlag.OVERDUE))")
    int raiseDeadlineAlert(@Param("id") UUID id, @Param("flag") DeadlineFlag flag);
}
