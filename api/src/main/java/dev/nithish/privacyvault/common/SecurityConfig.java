package dev.nithish.privacyvault.common;

import dev.nithish.privacyvault.audit.AuditAction;
import dev.nithish.privacyvault.audit.AuditResult;
import dev.nithish.privacyvault.audit.AuditService;
import dev.nithish.privacyvault.auth.OAuthCallbackHostFilter;
import dev.nithish.privacyvault.auth.CsrfDoubleSubmitFilter;
import dev.nithish.privacyvault.auth.GithubOAuth2UserService;
import dev.nithish.privacyvault.auth.LoginSuccessHandler;
import dev.nithish.privacyvault.auth.RefreshCookies;
import dev.nithish.privacyvault.session.SessionCheckFilter;
import dev.nithish.privacyvault.session.SessionService;
import java.util.List;
import java.util.Set;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.Customizer;
import org.springframework.security.oauth2.server.resource.web.authentication.BearerTokenAuthenticationFilter;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpStatus;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizationRequestResolver;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestCustomizers;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestResolver;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.oauth2.client.web.OAuth2LoginAuthenticationFilter;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.HttpStatusEntryPoint;

/**
 * Deny by default. Reachable: health, JWKS, the GitHub OAuth2 login endpoints (their filters run before
 * authorization) and /api/v1/** with a valid RS256 access token plus a per-endpoint @PreAuthorize.
 */
@Configuration
@EnableMethodSecurity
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
            JwtAuthenticationConverter jwtConverter,
            LoginSuccessHandler loginSuccessHandler,
            SessionService sessions,
            AuditService audit,
            @Value("${PV_WEB_ORIGIN:http://localhost:5173}") String webOrigin,
            @Value("${PV_API_BASE_URL:http://localhost:8080}") String apiBaseUrl) throws Exception {
        http
            // Spring's own CSRF is off on purpose: API calls authenticate with a bearer header (not attached
            // automatically by browsers) and the only cookie-authenticated endpoints are guarded below.
            .csrf(c -> c.disable())
            .cors(Customizer.withDefaults())
            .addFilterBefore(new CsrfDoubleSubmitFilter(
                    Set.of(RefreshCookies.AUTH_PATH + "/refresh", RefreshCookies.AUTH_PATH + "/logout")),
                    BearerTokenAuthenticationFilter.class)
            // Behind the web app's proxy the GitHub callback must look like it arrived at PV_API_BASE_URL.
            .addFilterBefore(new OAuthCallbackHostFilter(apiBaseUrl), OAuth2LoginAuthenticationFilter.class)
            // FR-2.2: a valid JWT is not enough; its session (sid) must still exist in Redis.
            .addFilterAfter(new SessionCheckFilter(sessions), BearerTokenAuthenticationFilter.class)
            .authorizeHttpRequests(a -> a
                .requestMatchers("/actuator/health", "/.well-known/jwks.json").permitAll()
                // OpenAPI docs: a description of the API, not data (switch off with PV_API_DOCS_ENABLED=false).
                .requestMatchers(HttpMethod.GET, "/v3/api-docs", "/v3/api-docs/**", "/swagger-ui.html",
                        "/swagger-ui/**").permitAll()
                // The refresh cookie is the credential here (CSRF filter + token rotation protect it).
                .requestMatchers(HttpMethod.POST, RefreshCookies.AUTH_PATH + "/refresh",
                        RefreshCookies.AUTH_PATH + "/logout").permitAll()
                // Step-up starts as a browser navigation authenticated by the refresh cookie (FR-6.3).
                .requestMatchers(HttpMethod.GET, RefreshCookies.AUTH_PATH + "/step-up").permitAll()
                // API: must carry a valid token; the role rule is the @PreAuthorize on each handler
                // (EndpointAuthorizationTest fails the build if one is missing). Anything else: denied.
                .requestMatchers("/api/v1/**").authenticated()
                .anyRequest().denyAll())
            // Access tokens are verified here (RS256, our keys only). Roles come from the role claim.
            .oauth2ResourceServer(rs -> rs.jwt(j -> j.jwtAuthenticationConverter(jwtConverter)))
            // An API answers 401, it does not redirect browsers to a login page.
            .exceptionHandling(e -> e.authenticationEntryPoint(new HttpStatusEntryPoint(HttpStatus.UNAUTHORIZED)))
            .oauth2Login(o -> o
                .authorizationEndpoint(ae -> ae.authorizationRequestResolver(resolver))
                .userInfoEndpoint(u -> u.userService(githubUsers))
                .successHandler(loginSuccessHandler)
                .failureHandler((req, res, ex) -> {
                    audit.recordIndependent(AuditAction.LOGIN_FAILURE, null, null, "github", AuditResult.FAILURE);
                    res.sendRedirect(webOrigin + "/?error=login_failed");
                }));
        return http.build();
    }

    /** CORS: only the web app's origin, with credentials (the refresh cookie). Nothing else. */
    @Bean
    CorsConfigurationSource corsConfigurationSource(
            @Value("${PV_WEB_ORIGIN:http://localhost:5173}") String webOrigin) {
        var cors = new CorsConfiguration();
        cors.setAllowedOrigins(List.of(webOrigin));
        cors.setAllowedMethods(List.of("GET", "POST", "DELETE", "OPTIONS"));
        cors.setAllowedHeaders(List.of("Authorization", "Content-Type", RefreshCookies.CSRF_HEADER));
        cors.setAllowCredentials(true);
        cors.setMaxAge(600L);
        var source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/**", cors);
        return source;
    }
}
