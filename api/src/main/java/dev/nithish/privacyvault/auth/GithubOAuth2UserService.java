package dev.nithish.privacyvault.auth;

import org.springframework.security.oauth2.client.userinfo.DefaultOAuth2UserService;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserRequest;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserService;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.stereotype.Component;

/** Loads the GitHub profile, then creates/updates our user row keyed by the immutable GitHub id. */
@Component
public class GithubOAuth2UserService implements OAuth2UserService<OAuth2UserRequest, OAuth2User> {

    private final OAuth2UserService<OAuth2UserRequest, OAuth2User> delegate = new DefaultOAuth2UserService();
    private final UserProvisioningService provisioning;

    public GithubOAuth2UserService(UserProvisioningService provisioning) {
        this.provisioning = provisioning;
    }

    @Override
    public OAuth2User loadUser(OAuth2UserRequest request) throws OAuth2AuthenticationException {
        OAuth2User githubUser = delegate.loadUser(request);
        Object id = githubUser.getAttribute("id");
        if (!(id instanceof Number n)) {
            // Generic message; nothing from the profile is logged or echoed.
            throw new OAuth2AuthenticationException(new OAuth2Error("invalid_user_info"));
        }
        provisioning.loginGithubUser(n.longValue());
        return githubUser;
    }
}
