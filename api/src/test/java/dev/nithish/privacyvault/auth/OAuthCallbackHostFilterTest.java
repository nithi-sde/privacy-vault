package dev.nithish.privacyvault.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import jakarta.servlet.http.HttpServletRequest;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.web.util.UrlUtils;

/** The GitHub callback, arriving through the Vercel proxy, must match the redirect_uri built from PV_API_BASE_URL. */
class OAuthCallbackHostFilterTest {

    private static HttpServletRequest pass(OAuthCallbackHostFilter filter, MockHttpServletRequest request)
            throws Exception {
        var seen = new AtomicReference<HttpServletRequest>();
        filter.doFilter(request, new MockHttpServletResponse(),
                (req, res) -> seen.set((HttpServletRequest) req));
        return seen.get();
    }

    private static MockHttpServletRequest arrivingAtRender(String uri) {
        var r = new MockHttpServletRequest("GET", uri);
        r.setScheme("http");                                // Render's proxy talks plain HTTP to the container
        r.setServerName("privacyvault-api.onrender.com");
        r.setServerPort(10000);
        r.addHeader("X-Forwarded-Host", "evil.example");    // must be ignored
        r.setQueryString("code=abc&state=xyz");
        return r;
    }

    @Test
    void theCallbackUrlIsRebuiltFromTheConfiguredBaseUrl() throws Exception {
        var filter = new OAuthCallbackHostFilter("https://privacyvault.vercel.app");

        var seen = pass(filter, arrivingAtRender("/login/oauth2/code/github"));

        // exactly what OAuth2LoginAuthenticationFilter compares with the stored redirect_uri
        assertThat(UrlUtils.buildFullRequestUrl(seen))
                .isEqualTo("https://privacyvault.vercel.app/login/oauth2/code/github?code=abc&state=xyz");
        assertThat(seen.getRequestURL()).hasToString("https://privacyvault.vercel.app/login/oauth2/code/github");
        assertThat(seen.isSecure()).isTrue();
    }

    @Test
    void localDevelopmentKeepsTheNonDefaultPort() throws Exception {
        var filter = new OAuthCallbackHostFilter("http://localhost:5173");

        var seen = pass(filter, arrivingAtRender("/login/oauth2/code/github"));

        assertThat(UrlUtils.buildFullRequestUrl(seen))
                .isEqualTo("http://localhost:5173/login/oauth2/code/github?code=abc&state=xyz");
    }

    @Test
    void otherPathsAreUntouched() throws Exception {
        var filter = new OAuthCallbackHostFilter("https://privacyvault.vercel.app");
        var original = arrivingAtRender("/api/v1/me");

        assertThat(pass(filter, original)).isSameAs(original);
    }

    @Test
    void aRelativeBaseUrlIsRejectedAtStartup() {
        assertThatThrownBy(() -> new OAuthCallbackHostFilter("privacyvault.vercel.app"))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
