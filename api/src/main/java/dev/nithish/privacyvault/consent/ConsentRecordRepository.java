package dev.nithish.privacyvault.consent;

import java.util.List;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

/** Insert and read only. There are deliberately no update or delete methods here. */
public interface ConsentRecordRepository extends JpaRepository<ConsentRecord, UUID> {

    List<ConsentRecord> findByUserIdOrderByCreatedAtDesc(UUID userId);
}
