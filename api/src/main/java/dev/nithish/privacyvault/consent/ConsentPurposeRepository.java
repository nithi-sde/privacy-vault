package dev.nithish.privacyvault.consent;

import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface ConsentPurposeRepository extends JpaRepository<ConsentPurpose, UUID> {

    List<ConsentPurpose> findByActiveTrueOrderByCode();

    Optional<ConsentPurpose> findByCodeAndActiveTrue(String code);
}
