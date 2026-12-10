package dev.nithish.privacyvault.auth;

import java.time.Clock;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionOperations;

/** FR-1.2: first login creates the user, later logins update last_active_at. */
@Service
public class UserProvisioningService {

    private static final Logger log = LoggerFactory.getLogger(UserProvisioningService.class);

    private final UserRepository users;
    private final Clock clock;
    private final TransactionOperations tx;

    public UserProvisioningService(UserRepository users, Clock clock, TransactionOperations tx) {
        this.users = users;
        this.clock = clock;
        this.tx = tx;
    }

    public UserAccount loginGithubUser(long githubId) {
        try {
            return tx.execute(s -> upsert(githubId));
        } catch (DataIntegrityViolationException raced) {
            // Two first-logins for the same GitHub id raced; the unique constraint rejected one. Retry as update.
            return tx.execute(s -> upsert(githubId));
        }
    }

    private UserAccount upsert(long githubId) {
        var now = clock.instant();
        var existing = users.findByGithubId(githubId);
        if (existing.isPresent()) {
            var user = existing.get();
            user.touch(now);
            return users.saveAndFlush(user);
        }
        var created = users.saveAndFlush(
                new UserAccount(UUID.randomUUID(), githubId, Role.USER, UserStatus.ACTIVE, now));
        log.info("Created user {}", created.getId()); // internal id only, never GitHub profile data
        return created;
    }
}
