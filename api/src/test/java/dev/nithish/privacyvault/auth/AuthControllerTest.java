package dev.nithish.privacyvault.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import dev.nithish.privacyvault.auth.jwt.AccessTokenService;
import dev.nithish.privacyvault.auth.jwt.JwtDecoderConfig;
import dev.nithish.privacyvault.auth.jwt.TestJwtKeys;
import dev.nithish.privacyvault.common.ClockConfig;
import dev.nithish.privacyvault.common.SecurityConfig;
import jakarta.servlet.http.Cookie;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpHeaders;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

/** No DB, no Docker. Cookie attributes, CSRF double-submit, generic 401s and CORS (FR-1.4, 1.5, rules 2, 9). */
@WebMvcTest({AuthController.class, MeController.class})
@Import({dev.nithish.privacyvault.support.SliceTestSupport.class, SecurityConfig.class, GithubOAuth2UserService.class, LoginSuccessHandler.class, JwtDecoderConfig.class,
        ClockConfig.class, TestJwtKeys.Config.class, AccessTokenService.class})
class AuthControllerTest {

    static final String RAW = "R".repeat(43);
    static final String CSRF = "csrf-value-123";

    @Autowired MockMvc mvc;
    @MockitoBean RefreshTokenService refreshTokens;
    @MockitoBean UserProvisioningService provisioning;

    private RefreshTokenService.Rotation rotation(UUID user) {
        return new RefreshTokenService.Rotation("N".repeat(43), Instant.now().plus(6, ChronoUnit.DAYS), user,
                Role.USER, UUID.randomUUID());
    }

    // ---- CSRF double-submit -------------------------------------------------------------------------

    @Test
    void refreshWithoutCsrfIs403AndNeverReachesTheService() throws Exception {
        mvc.perform(post("/api/v1/auth/refresh").cookie(new Cookie(RefreshCookies.REFRESH, RAW)))
                .andExpect(status().isForbidden());
        verifyNoInteractions(refreshTokens);
    }

    @Test
    void headerWithoutCsrfCookieIs403() throws Exception {
        mvc.perform(post("/api/v1/auth/refresh").cookie(new Cookie(RefreshCookies.REFRESH, RAW))
                        .header(RefreshCookies.CSRF_HEADER, CSRF))
                .andExpect(status().isForbidden());
        verifyNoInteractions(refreshTokens);
    }

    @Test
    void cookieWithoutHeaderAndMismatchedHeaderAre403() throws Exception {
        var cookies = new Cookie[] {new Cookie(RefreshCookies.REFRESH, RAW), new Cookie(RefreshCookies.CSRF, CSRF)};
        mvc.perform(post("/api/v1/auth/refresh").cookie(cookies)).andExpect(status().isForbidden());
        mvc.perform(post("/api/v1/auth/refresh").cookie(cookies).header(RefreshCookies.CSRF_HEADER, "other"))
                .andExpect(status().isForbidden());
        mvc.perform(post("/api/v1/auth/refresh").cookie(new Cookie(RefreshCookies.CSRF, ""))
                        .header(RefreshCookies.CSRF_HEADER, ""))
                .andExpect(status().isForbidden());
        verifyNoInteractions(refreshTokens);
    }

    // ---- success path ---------------------------------------------------------------------------------

    @Test
    void validRefreshRotatesSetsHardenedCookiesAndReturnsAnAccessTokenThatWorks() throws Exception {
        var user = UUID.randomUUID();
        when(refreshTokens.rotate(RAW)).thenReturn(rotation(user));

        var result = mvc.perform(post("/api/v1/auth/refresh")
                        .cookie(new Cookie(RefreshCookies.REFRESH, RAW), new Cookie(RefreshCookies.CSRF, CSRF))
                        .header(RefreshCookies.CSRF_HEADER, CSRF))
                .andExpect(status().isOk())
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, containsString("no-store")))
                .andExpect(jsonPath("$.tokenType").value("Bearer"))
                .andExpect(jsonPath("$.expiresIn").value(900))
                .andExpect(jsonPath("$.accessToken").isNotEmpty())
                .andReturn();

        List<String> cookies = result.getResponse().getHeaders(HttpHeaders.SET_COOKIE);
        assertThat(cookies).hasSize(2);
        String refresh = cookies.stream().filter(c -> c.startsWith("refresh_token=")).findFirst().orElseThrow();
        assertThat(refresh).startsWith("refresh_token=" + "N".repeat(43))
                .contains("HttpOnly").contains("Secure").contains("SameSite=Strict")
                .contains("Path=/api/v1/auth").contains("Max-Age=");
        String csrf = cookies.stream().filter(c -> c.startsWith("csrf_token=")).findFirst().orElseThrow();
        assertThat(csrf).doesNotContain("HttpOnly").contains("Secure").contains("SameSite=Strict")
                .contains("Path=/").doesNotContain("csrf_token=" + CSRF); // CSRF token is rotated too

        // The issued access token is accepted by the resource server and carries the rotated identity.
        String body = result.getResponse().getContentAsString();
        String token = body.replaceAll(".*\"accessToken\":\"([^\"]+)\".*", "$1");
        mvc.perform(get("/api/v1/me").header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").value(user.toString()))
                .andExpect(jsonPath("$.role").value("USER"));
    }

    // ---- failure path ---------------------------------------------------------------------------------

    @Test
    void anyRefreshFailureIsAGeneric401AndClearsBothCookies() throws Exception {
        when(refreshTokens.rotate(any())).thenThrow(new InvalidRefreshTokenException());

        var result = mvc.perform(post("/api/v1/auth/refresh")
                        .cookie(new Cookie(RefreshCookies.REFRESH, RAW), new Cookie(RefreshCookies.CSRF, CSRF))
                        .header(RefreshCookies.CSRF_HEADER, CSRF))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.detail").value("Authentication is required."))
                .andReturn();

        List<String> cookies = result.getResponse().getHeaders(HttpHeaders.SET_COOKIE);
        assertThat(cookies).hasSize(2).allSatisfy(c -> assertThat(c).contains("Max-Age=0"));
        assertThat(result.getResponse().getContentAsString()).doesNotContainIgnoringCase("reuse")
                .doesNotContainIgnoringCase("expired").doesNotContain(RAW);
    }

    @Test
    void missingRefreshCookieIs401() throws Exception {
        when(refreshTokens.rotate(any())).thenThrow(new InvalidRefreshTokenException());

        mvc.perform(post("/api/v1/auth/refresh")
                        .cookie(new Cookie(RefreshCookies.CSRF, CSRF))
                        .header(RefreshCookies.CSRF_HEADER, CSRF))
                .andExpect(status().isUnauthorized());
        verify(refreshTokens).rotate(null);
    }

    @Test
    void refreshOnlyAcceptsPost() throws Exception {
        mvc.perform(get("/api/v1/auth/refresh")).andExpect(status().is4xxClientError());
        verifyNoInteractions(refreshTokens);
    }

    // ---- logout (Day 6) --------------------------------------------------------------------------------

    @Test
    void logoutWithoutCsrfIs403AndRevokesNothing() throws Exception {
        mvc.perform(post("/api/v1/auth/logout").cookie(new Cookie(RefreshCookies.REFRESH, RAW)))
                .andExpect(status().isForbidden());
        verifyNoInteractions(refreshTokens);
    }

    @Test
    void logoutRevokesTheFamilyAndClearsBothCookies() throws Exception {
        var result = mvc.perform(post("/api/v1/auth/logout")
                        .cookie(new Cookie(RefreshCookies.REFRESH, RAW), new Cookie(RefreshCookies.CSRF, CSRF))
                        .header(RefreshCookies.CSRF_HEADER, CSRF))
                .andExpect(status().isNoContent())
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, containsString("no-store")))
                .andReturn();
        verify(refreshTokens).revoke(RAW);
        List<String> cookies = result.getResponse().getHeaders(HttpHeaders.SET_COOKIE);
        assertThat(cookies).hasSize(2).allSatisfy(c -> assertThat(c).contains("Max-Age=0"));
    }

    @Test
    void logoutWithoutARefreshCookieStillSucceeds() throws Exception {
        mvc.perform(post("/api/v1/auth/logout")
                        .cookie(new Cookie(RefreshCookies.CSRF, CSRF))
                        .header(RefreshCookies.CSRF_HEADER, CSRF))
                .andExpect(status().isNoContent());
        verify(refreshTokens).revoke(null);
    }

    // ---- CORS ---------------------------------------------------------------------------------------

    @Test
    void preflightFromTheWebOriginIsAllowedWithCredentials() throws Exception {
        mvc.perform(options("/api/v1/auth/refresh")
                        .header(HttpHeaders.ORIGIN, "http://localhost:5173")
                        .header(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, "POST")
                        .header(HttpHeaders.ACCESS_CONTROL_REQUEST_HEADERS, "x-csrf-token"))
                .andExpect(status().isOk())
                .andExpect(header().string(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, "http://localhost:5173"))
                .andExpect(header().string(HttpHeaders.ACCESS_CONTROL_ALLOW_CREDENTIALS, "true"));
    }

    @Test
    void preflightFromAnyOtherOriginIsRejected() throws Exception {
        mvc.perform(options("/api/v1/auth/refresh")
                        .header(HttpHeaders.ORIGIN, "https://evil.example")
                        .header(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, "POST"))
                .andExpect(status().isForbidden());
    }
}
