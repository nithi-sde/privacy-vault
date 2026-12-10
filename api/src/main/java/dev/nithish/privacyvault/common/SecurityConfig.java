package dev.nithish.privacyvault.common;

import dev.nithish.privacyvault.auth.GithubOAuth2UserService;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpStatus;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizationRequestResolver;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestCustomizers;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestResolver;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.HttpStatusEntryPoint;

/**
 * Deny by default. Only the health probe and the GitHub OAuth2 login endpoints are reachable
 * (the OAuth filters run before authorization). Tokens/sessions replace this on Days 4-5.
 */
@Configuration
public class SecurityConfig {

    /** Authorization Code flow with PKCE (S256) in addition to the default random `state` (FR-1.1). */
    @Bean
    OAuth2AuthorizationRequestResolver authorizationRequestResolver(ClientRegistrationRepository registrations) {
        var resolver = new DefaultOAuth2AuthorizationRequestResolver(registrations, "/oauth2/authorization");
        resolver.setAuthorizationRequestCustomizer(OAuth2AuthorizationRequestCustomizers.withPkce());
        return resolver;
    }

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http,
            OAuth2AuthorizationRequestResolver resolver,
            GithubOAuth2UserService githubUsers,
            @Value("${PV_WEB_ORIGIN:http://localhost:5173}") String webOrigin) throws Exception {
        http
            .authorizeHttpRequests(a -> a
                .requestMatchers("/actuator/health").permitAll()
                .anyRequest().denyAll())
            // An API answers 401, it does not redirect browsers to a login page.
            .exceptionHandling(e -> e.authenticationEntryPoint(new HttpStatusEntryPoint(HttpStatus.UNAUTHORIZED)))
            .oauth2Login(o -> o
                .authorizationEndpoint(ae -> ae.authorizationRequestResolver(resolver))
                .userInfoEndpoint(u -> u.userService(githubUsers))
                .successHandler((req, res, auth) -> {
                    // Day 3: the user row is provisioned; no server session is kept (the profile held in
                    // it contains PII). Day 4-5 issue the JWT + refresh cookie here instead.
                    var session = req.getSession(false);
                    if (session != null) {
                        session.invalidate();
                    }
                    res.sendRedirect(webOrigin + "/");
                })
                .failureHandler((req, res, ex) -> res.sendRedirect(webOrigin + "/?error=login_failed")));
        return http.build();
    }
}
