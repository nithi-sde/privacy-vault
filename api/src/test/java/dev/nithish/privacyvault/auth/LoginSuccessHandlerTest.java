package dev.nithish.privacyvault.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.core.user.DefaultOAuth2User;

/** No Spring, no DB. After login: cookies set, no token in the URL, login session dropped. */
class LoginSuccessHandlerTest {

    static final Instant NOW = Instant.parse("2026-12-15T10:00:00Z");

    @Test
    void setsHardenedCookiesRedirectsWithoutAnyTokenAndInvalidatesTheSession() throws Exception {
        var refreshTokens = mock(RefreshTokenService.class);
        var userId = UUID.randomUUID();
        when(refreshTokens.issue(eq(userId), any())).thenReturn(
                new RefreshTokenService.Issued("T".repeat(43), NOW.plusSeconds(7 * 24 * 3600)));
        var store = new dev.nithish.privacyvault.support.InMemorySessionStore();
        var sessions = new dev.nithish.privacyvault.session.SessionService(store,
                mock(RefreshTokenRepository.class), Clock.fixed(NOW, ZoneOffset.UTC));
        var handler = new LoginSuccessHandler(refreshTokens, sessions, Clock.fixed(NOW, ZoneOffset.UTC),
                "https://app.example");

        var principal = new DefaultOAuth2User(List.of(new SimpleGrantedAuthority("ROLE_USER")),
                Map.of("id", 42L, GithubOAuth2UserService.USER_ID, userId.toString()), "id");
        var auth = new OAuth2AuthenticationToken(principal, principal.getAuthorities(), "github");
        var request = new MockHttpServletRequest();
        request.setRemoteAddr("203.0.113.77");
        request.addHeader(HttpHeaders.USER_AGENT,
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/605.1.15 Version/17.0 Safari/605.1.15");
        var session = request.getSession(true); // the OAuth state session
        var response = new MockHttpServletResponse();

        handler.onAuthenticationSuccess(request, response, auth);

        assertThat(response.getRedirectedUrl()).isEqualTo("https://app.example/")
                .doesNotContain("T".repeat(43)).doesNotContain("token");
        List<String> cookies = response.getHeaders(HttpHeaders.SET_COOKIE);
        assertThat(cookies).hasSize(2);
        assertThat(cookies.get(0)).startsWith("refresh_token=" + "T".repeat(43))
                .contains("HttpOnly").contains("Secure").contains("SameSite=Strict")
                .contains("Path=/api/v1/auth").contains("Max-Age=604800");
        assertThat(cookies.get(1)).startsWith("csrf_token=").doesNotContain("HttpOnly").contains("SameSite=Strict");
        assertThat(response.getHeader(HttpHeaders.CACHE_CONTROL)).isEqualTo("no-store");
        assertThat(((org.springframework.mock.web.MockHttpSession) session).isInvalid()).isTrue();
        // FR-2.1: a Redis session was created and the refresh family is bound to it.
        assertThat(store.sessions).hasSize(1);
        var created = store.sessions.values().iterator().next();
        assertThat(created.userId()).isEqualTo(userId);
        assertThat(created.device()).isEqualTo("Safari on macOS");
        assertThat(created.ipTrunc()).isEqualTo("203.0.113.0"); // never the full IP
        verify(refreshTokens).issue(userId, created.id());
    }
}
