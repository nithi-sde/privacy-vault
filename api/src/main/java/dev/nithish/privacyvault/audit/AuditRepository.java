package dev.nithish.privacyvault.audit;

import java.util.List;
import java.util.UUID;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

/** Insert and read only. */
public interface AuditRepository extends JpaRepository<AuditEvent, UUID>, JpaSpecificationExecutor<AuditEvent> {

    /** FR-8.4: events the user did, or that concern them. */
    @Query("select e from AuditEvent e where e.actorId = :userId or e.subjectId = :userId order by e.ts desc")
    List<AuditEvent> findForUser(@Param("userId") UUID userId, Pageable page);
}
