package dev.nithish.privacyvault.auth;

import dev.nithish.privacyvault.crypto.DataKeyService;
import dev.nithish.privacyvault.crypto.EmailHmac;
import java.time.Clock;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionOperations;

/**
 * FR-1.2: first login creates the user, later logins update last_active_at and re-sync the encrypted email and
 * name from GitHub. The user's data key is created before any PII is written (FR-5.2).
 */
@Service
public class UserProvisioningService {

    private static final Logger log = LoggerFactory.getLogger(UserProvisioningService.class);

    /** Profile data from GitHub. Either field may be null (GitHub users can hide both). */
    public record GithubProfile(String email, String name) {
        @Override
        public String toString() {
            return "GithubProfile[***]"; // FR-5.4: never printable
        }
    }

    private final UserRepository users;
    private final DataKeyService keys;
    private final EmailHmac emailHmac;
    private final Clock clock;
    private final TransactionOperations tx;

    public UserProvisioningService(UserRepository users, DataKeyService keys, EmailHmac emailHmac, Clock clock,
            TransactionOperations tx) {
        this.users = users;
        this.keys = keys;
        this.emailHmac = emailHmac;
        this.clock = clock;
        this.tx = tx;
    }

    /** Login without profile data (tests, re-login where the profile is unchanged). */
    public UserAccount loginGithubUser(long githubId) {
        return loginGithubUser(githubId, null);
    }

    public UserAccount loginGithubUser(long githubId, GithubProfile profile) {
        try {
            return tx.execute(s -> upsert(githubId, profile));
        } catch (DataIntegrityViolationException raced) {
            // Two first-logins for the same GitHub id raced; the unique constraint rejected one. Retry as update.
            return tx.execute(s -> upsert(githubId, profile));
        }
    }

    private UserAccount upsert(long githubId, GithubProfile profile) {
        var now = clock.instant();
        var existing = users.findByGithubId(githubId);
        UserAccount user;
        if (existing.isPresent()) {
            user = existing.get();
            user.touch(now);
        } else {
            user = users.saveAndFlush(new UserAccount(UUID.randomUUID(), githubId, Role.USER, UserStatus.ACTIVE, now));
            log.info("Created user {}", user.getId()); // internal id only, never GitHub profile data
        }
        keys.ensureKey(user.getId()); // before any PII is flushed for this user
        if (profile != null) {
            String email = blankToNull(profile.email());
            user.updateProfile(email, email == null ? null : emailHmac.ofEmail(email), blankToNull(profile.name()));
        }
        return users.saveAndFlush(user);
    }

    private static String blankToNull(String s) {
        return s == null || s.isBlank() ? null : s.trim();
    }
}
