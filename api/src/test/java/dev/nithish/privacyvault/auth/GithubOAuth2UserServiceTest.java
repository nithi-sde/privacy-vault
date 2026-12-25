package dev.nithish.privacyvault.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserRequest;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserService;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.user.DefaultOAuth2User;
import org.springframework.security.oauth2.core.user.OAuth2User;

/** Privacy by design: the GitHub profile (email, name, avatar...) must not survive past this class. */
class GithubOAuth2UserServiceTest {

    @SuppressWarnings("unchecked")
    final OAuth2UserService<OAuth2UserRequest, OAuth2User> delegate = mock(OAuth2UserService.class);
    final UserProvisioningService provisioning = mock(UserProvisioningService.class);
    final GithubEmailClient emails = mock(GithubEmailClient.class);
    final GithubOAuth2UserService service = new GithubOAuth2UserService(delegate, provisioning, emails);
    final OAuth2UserRequest request = mock(OAuth2UserRequest.class);

    @Test
    void returnsAMinimalPrincipalWithIdsOnly() {
        var githubProfile = new DefaultOAuth2User(List.of(new SimpleGrantedAuthority("OAUTH2_USER")),
                Map.of("id", 42L, "login", "octocat", "email", "octo@example.com", "name", "Mona Lisa",
                        "avatar_url", "https://avatars.example/1"), "id");
        when(delegate.loadUser(request)).thenReturn(githubProfile);
        var userId = UUID.randomUUID();
        when(provisioning.loginGithubUser(org.mockito.ArgumentMatchers.eq(42L), org.mockito.ArgumentMatchers.any()))
                .thenReturn(
                new UserAccount(userId, 42L, Role.USER, UserStatus.ACTIVE, Instant.parse("2026-12-15T10:00:00Z")));

        OAuth2User principal = service.loadUser(request);

        assertThat(principal.getAttributes().keySet()).isEqualTo(Set.of("id", GithubOAuth2UserService.USER_ID));
        assertThat((String) principal.getAttribute(GithubOAuth2UserService.USER_ID)).isEqualTo(userId.toString());
        assertThat(principal.getAttributes().toString()).doesNotContain("octo@example.com")
                .doesNotContain("Mona Lisa").doesNotContain("octocat");
        assertThat(principal.getAuthorities()).extracting(Object::toString).containsExactly("ROLE_USER");
    }

    @Test
    void profileWithoutANumericIdIsRejectedAndNothingIsProvisioned() {
        when(delegate.loadUser(request)).thenReturn(new DefaultOAuth2User(
                List.of(new SimpleGrantedAuthority("OAUTH2_USER")), Map.of("login", "octocat"), "login"));

        assertThatThrownBy(() -> service.loadUser(request)).isInstanceOf(OAuth2AuthenticationException.class);
        verifyNoInteractions(provisioning);
    }

    // ---- Day 11: profile goes to encrypted storage, not into the principal ----------------------------

    @Test
    void publicEmailAndNameArePassedToProvisioning() {
        when(delegate.loadUser(request)).thenReturn(new DefaultOAuth2User(List.of(new SimpleGrantedAuthority("X")),
                Map.of("id", 42L, "email", "octo@example.com", "name", "Mona Lisa"), "id"));
        when(provisioning.loginGithubUser(org.mockito.ArgumentMatchers.eq(42L), org.mockito.ArgumentMatchers.any()))
                .thenReturn(new UserAccount(UUID.randomUUID(), 42L, Role.USER, UserStatus.ACTIVE, Instant.now()));

        service.loadUser(request);

        org.mockito.Mockito.verify(provisioning).loginGithubUser(42L,
                new UserProvisioningService.GithubProfile("octo@example.com", "Mona Lisa"));
        verifyNoInteractions(emails);
    }

    @Test
    void privateEmailIsFetchedFromTheEmailsApi() {
        when(delegate.loadUser(request)).thenReturn(new DefaultOAuth2User(List.of(new SimpleGrantedAuthority("X")),
                Map.of("id", 42L), "id"));
        var token = new org.springframework.security.oauth2.core.OAuth2AccessToken(
                org.springframework.security.oauth2.core.OAuth2AccessToken.TokenType.BEARER, "gho_x", Instant.now(),
                Instant.now().plusSeconds(60));
        when(request.getAccessToken()).thenReturn(token);
        when(emails.primaryVerifiedEmail("gho_x")).thenReturn(java.util.Optional.of("private@example.com"));
        when(provisioning.loginGithubUser(org.mockito.ArgumentMatchers.eq(42L), org.mockito.ArgumentMatchers.any()))
                .thenReturn(new UserAccount(UUID.randomUUID(), 42L, Role.USER, UserStatus.ACTIVE, Instant.now()));

        service.loadUser(request);

        org.mockito.Mockito.verify(provisioning).loginGithubUser(42L,
                new UserProvisioningService.GithubProfile("private@example.com", null));
    }
}
