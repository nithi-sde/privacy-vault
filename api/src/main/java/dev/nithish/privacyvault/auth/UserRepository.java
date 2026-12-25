package dev.nithish.privacyvault.auth;

import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface UserRepository extends JpaRepository<UserAccount, UUID> {
    Optional<UserAccount> findByGithubId(long githubId);

    /** FR-5.3: lookup by HMAC(email); the plaintext email is never queried or stored. */
    Optional<UserAccount> findByEmailHmac(String emailHmac);
}
