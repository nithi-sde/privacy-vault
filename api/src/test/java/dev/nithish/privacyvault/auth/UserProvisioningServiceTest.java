package dev.nithish.privacyvault.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.transaction.support.TransactionOperations;

class UserProvisioningServiceTest {

    static final Instant T1 = Instant.parse("2026-12-10T10:00:00Z");
    static final Instant T2 = Instant.parse("2026-12-11T10:00:00Z");

    UserRepository repo = mock(UserRepository.class);
    dev.nithish.privacyvault.crypto.DataKeyService keys = mock(dev.nithish.privacyvault.crypto.DataKeyService.class);

    UserProvisioningService serviceAt(Instant now) {
        return new UserProvisioningService(repo, keys, new dev.nithish.privacyvault.crypto.EmailHmac(new byte[32]),
                Clock.fixed(now, ZoneOffset.UTC), TransactionOperations.withoutTransaction(), "1000001, 1000002",
                mock(dev.nithish.privacyvault.audit.AuditService.class));
    }

    @Test
    void firstLoginCreatesActiveUserWithRoleUser() {
        when(repo.findByGithubId(42L)).thenReturn(Optional.empty());
        when(repo.saveAndFlush(any(UserAccount.class))).thenAnswer(i -> i.getArgument(0));

        UserAccount u = serviceAt(T1).loginGithubUser(42L);

        assertThat(u.getGithubId()).isEqualTo(42L);
        assertThat(u.getRole()).isEqualTo(Role.USER);
        assertThat(u.getStatus()).isEqualTo(UserStatus.ACTIVE);
        assertThat(u.getId()).isNotNull();
        assertThat(u.getCreatedAt()).isEqualTo(T1);
    }

    @Test
    void repeatLoginUpdatesLastActiveButKeepsIdentity() {
        var existing = new UserAccount(java.util.UUID.randomUUID(), 42L, Role.USER, UserStatus.ACTIVE, T1);
        when(repo.findByGithubId(42L)).thenReturn(Optional.of(existing));
        when(repo.saveAndFlush(existing)).thenReturn(existing);

        UserAccount u = serviceAt(T2).loginGithubUser(42L);

        assertThat(u).isSameAs(existing);
        assertThat(u.getLastActiveAt()).isEqualTo(T2);
        assertThat(u.getCreatedAt()).isEqualTo(T1);
    }

    @Test
    void concurrentFirstLoginRetriesAsUpdate() {
        var existing = new UserAccount(java.util.UUID.randomUUID(), 7L, Role.USER, UserStatus.ACTIVE, T1);
        when(repo.findByGithubId(7L)).thenReturn(Optional.empty()).thenReturn(Optional.of(existing));
        when(repo.saveAndFlush(any(UserAccount.class)))
                .thenThrow(new DataIntegrityViolationException("duplicate github_id"))
                .thenAnswer(i -> i.getArgument(0));

        UserAccount u = serviceAt(T2).loginGithubUser(7L);

        assertThat(u).isSameAs(existing);
        verify(repo, times(2)).saveAndFlush(any(UserAccount.class));
        verify(repo, never()).delete(any());
    }

    // ---- Day 11: encrypted profile ---------------------------------------------------------------------

    @Test
    void loginCreatesTheDataKeyAndStoresProfileAsPiiValuesWithAnEmailHmac() {
        when(repo.findByGithubId(9L)).thenReturn(Optional.empty());
        when(repo.saveAndFlush(any(UserAccount.class))).thenAnswer(i -> i.getArgument(0));

        UserAccount u = serviceAt(T1).loginGithubUser(9L,
                new UserProvisioningService.GithubProfile(" Alice@Example.com ", "Alice Example"));

        verify(keys).ensureKey(u.getId());
        assertThat(u.getEmail().value()).isEqualTo("Alice@Example.com");
        assertThat(u.getEmail().ownerId()).isEqualTo(u.getId());
        assertThat(u.getName().value()).isEqualTo("Alice Example");
        assertThat(u.getEmailHmac()).hasSize(64).isEqualTo(
                new dev.nithish.privacyvault.crypto.EmailHmac(new byte[32]).ofEmail("alice@example.com"));
    }

    @Test
    void profileToStringNeverShowsPii() {
        assertThat(new UserProvisioningService.GithubProfile("alice@example.com", "Alice").toString())
                .doesNotContain("alice").doesNotContain("Alice");
    }

    // ---- Day 14: admin bootstrap -----------------------------------------------------------------------

    @Test
    void githubIdsListedInPvAdminGithubIdsBecomePrivacyAdminOnLogin() {
        when(repo.findByGithubId(1000002L)).thenReturn(Optional.empty());
        when(repo.findByGithubId(55L)).thenReturn(Optional.empty());
        when(repo.saveAndFlush(any(UserAccount.class))).thenAnswer(i -> i.getArgument(0));

        assertThat(serviceAt(T1).loginGithubUser(1000002L).getRole()).isEqualTo(Role.PRIVACY_ADMIN);
        assertThat(serviceAt(T1).loginGithubUser(55L).getRole()).isEqualTo(Role.USER);
        assertThat(UserProvisioningService.parseIds("")).isEmpty();
    }
}
