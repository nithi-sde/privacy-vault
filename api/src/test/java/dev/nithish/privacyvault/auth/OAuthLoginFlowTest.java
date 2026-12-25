package dev.nithish.privacyvault.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import dev.nithish.privacyvault.auth.jwt.JwtDecoderConfig;
import dev.nithish.privacyvault.auth.jwt.TestJwtKeys;
import dev.nithish.privacyvault.common.ClockConfig;
import dev.nithish.privacyvault.common.SecurityConfig;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

/** No database, no Docker, no network: checks the redirect we send the browser to GitHub (FR-1.1). */
@WebMvcTest(MeController.class) // the OAuth endpoints are filters; one controller is enough
@Import({dev.nithish.privacyvault.support.SliceTestSupport.class, SecurityConfig.class, GithubOAuth2UserService.class, dev.nithish.privacyvault.auth.LoginSuccessHandler.class, JwtDecoderConfig.class, ClockConfig.class,
        TestJwtKeys.Config.class, dev.nithish.privacyvault.auth.jwt.AccessTokenService.class})
class OAuthLoginFlowTest {

    @Autowired MockMvc mvc;
    @MockitoBean UserProvisioningService provisioning;
    @MockitoBean dev.nithish.privacyvault.auth.RefreshTokenService refreshTokens;

    private String authorizeLocation() throws Exception {
        return mvc.perform(get("/oauth2/authorization/github"))
                .andExpect(status().is3xxRedirection())
                .andReturn().getResponse().getRedirectedUrl();
    }

    @Test
    void redirectsToGithubWithPkceS256AndState() throws Exception {
        String loc = authorizeLocation();
        assertThat(loc).startsWith("https://github.com/login/oauth/authorize?");
        assertThat(loc).contains("response_type=code");
        assertThat(loc).contains("code_challenge_method=S256");
        assertThat(loc).containsPattern("code_challenge=[A-Za-z0-9_-]{43}");
        assertThat(loc).containsPattern("state=[^&]{20,}");
        assertThat(loc).contains("scope=read:user");
        assertThat(loc).contains("redirect_uri=http://localhost:8080/login/oauth2/code/github");
    }

    @Test
    void stateAndChallengeAreFreshPerRequest() throws Exception {
        var state = Pattern.compile("state=([^&]+)");
        var challenge = Pattern.compile("code_challenge=([^&]+)");
        String a = authorizeLocation();
        String b = authorizeLocation();
        assertThat(find(state, a)).isNotEqualTo(find(state, b));
        assertThat(find(challenge, a)).isNotEqualTo(find(challenge, b));
    }

    @Test
    void callbackWithoutMatchingStateIsRejected() throws Exception {
        // Forged callback: no prior authorization request in the session, so state cannot match.
        mvc.perform(get("/login/oauth2/code/github").param("code", "x").param("state", "forged"))
                .andExpect(status().is3xxRedirection())
                .andExpect(result -> assertThat(result.getResponse().getRedirectedUrl())
                        .endsWith("/?error=login_failed"));
        org.mockito.Mockito.verifyNoInteractions(provisioning);
    }

    @Test
    void everythingElseIsUnauthorizedByDefault() throws Exception {
        mvc.perform(get("/api/v1/anything")).andExpect(status().isUnauthorized());
    }

    @Test
    void healthEndpointIsNotBlockedBySecurity() throws Exception {
        // The actuator is not part of this slice, so 404 (not 401/403) proves security let it through.
        mvc.perform(get("/actuator/health")).andExpect(status().isNotFound());
    }

    private static String find(Pattern p, String s) {
        var m = p.matcher(s);
        assertThat(m.find()).isTrue();
        return m.group(1);
    }
}
