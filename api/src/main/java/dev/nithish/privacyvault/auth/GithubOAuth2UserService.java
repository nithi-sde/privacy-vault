package dev.nithish.privacyvault.auth;

import java.util.List;
import java.util.Map;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.client.userinfo.DefaultOAuth2UserService;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserRequest;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserService;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.user.DefaultOAuth2User;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.stereotype.Component;

/**
 * Loads the GitHub profile, creates/updates our user row keyed by the immutable GitHub id, and returns a
 * MINIMAL principal (ids only). The GitHub profile (email, name, avatar...) is dropped here so it cannot
 * leak into a session, a log line or a token.
 */
@Component
public class GithubOAuth2UserService implements OAuth2UserService<OAuth2UserRequest, OAuth2User> {

    public static final String USER_ID = "userId";

    private final OAuth2UserService<OAuth2UserRequest, OAuth2User> delegate;
    private final UserProvisioningService provisioning;
    private final GithubEmailClient emails;

    @Autowired // two constructors: tell Spring which one to use (the other is for tests)
    public GithubOAuth2UserService(UserProvisioningService provisioning, GithubEmailClient emails) {
        this(new DefaultOAuth2UserService(), provisioning, emails);
    }

    GithubOAuth2UserService(OAuth2UserService<OAuth2UserRequest, OAuth2User> delegate,
            UserProvisioningService provisioning, GithubEmailClient emails) {
        this.delegate = delegate;
        this.provisioning = provisioning;
        this.emails = emails;
    }

    @Override
    public OAuth2User loadUser(OAuth2UserRequest request) throws OAuth2AuthenticationException {
        OAuth2User githubUser = delegate.loadUser(request);
        Object id = githubUser.getAttribute("id");
        if (!(id instanceof Number n)) {
            // Generic message; nothing from the profile is logged or echoed.
            throw new OAuth2AuthenticationException(new OAuth2Error("invalid_user_info"));
        }
        // Email and name go straight into encrypted columns (FR-1.2); they are not kept in the principal.
        String email = githubUser.getAttribute("email") instanceof String e && !e.isBlank() ? e
                : emails.primaryVerifiedEmail(request.getAccessToken().getTokenValue()).orElse(null);
        String name = githubUser.getAttribute("name") instanceof String nm ? nm : null;
        UserAccount user = provisioning.loginGithubUser(n.longValue(),
                new UserProvisioningService.GithubProfile(email, name));
        return new DefaultOAuth2User(
                List.of(new SimpleGrantedAuthority("ROLE_" + user.getRole().name())),
                Map.of("id", n.longValue(), USER_ID, user.getId().toString()),
                "id");
    }
}
