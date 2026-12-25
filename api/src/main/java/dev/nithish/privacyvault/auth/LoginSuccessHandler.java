package dev.nithish.privacyvault.auth;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.time.Clock;
import java.time.Duration;
import java.util.UUID;
import dev.nithish.privacyvault.common.ClientIp;
import dev.nithish.privacyvault.session.DeviceLabel;
import dev.nithish.privacyvault.session.SessionService;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.stereotype.Component;

/**
 * After GitHub login: start a new session id and refresh-token family, set the cookies, send the browser
 * back to the web app. The access token is NOT put in the redirect URL (URLs end up in history and logs);
 * the SPA gets it from POST /api/v1/auth/refresh.
 */
@Component
public class LoginSuccessHandler implements AuthenticationSuccessHandler {

    private final RefreshTokenService refreshTokens;
    private final SessionService sessions;
    private final Clock clock;
    private final String webOrigin;

    public LoginSuccessHandler(RefreshTokenService refreshTokens, SessionService sessions, Clock clock,
            @Value("${PV_WEB_ORIGIN:http://localhost:5173}") String webOrigin) {
        this.refreshTokens = refreshTokens;
        this.sessions = sessions;
        this.clock = clock;
        this.webOrigin = webOrigin;
    }

    @Override
    public void onAuthenticationSuccess(HttpServletRequest request, HttpServletResponse response,
            Authentication authentication) throws IOException {
        var principal = (OAuth2User) authentication.getPrincipal();
        UUID userId = UUID.fromString(principal.getAttribute(GithubOAuth2UserService.USER_ID));

        // FR-2.1: server-side session; its id becomes the sid claim of every access token of this login.
        var pvSession = sessions.create(userId, DeviceLabel.from(request.getHeader(HttpHeaders.USER_AGENT)),
                ClientIp.truncated(request));
        var issued = refreshTokens.issue(userId, pvSession.id());
        Duration maxAge = Duration.between(clock.instant(), issued.expiresAt());
        response.addHeader(HttpHeaders.SET_COOKIE, RefreshCookies.refresh(issued.rawToken(), maxAge).toString());
        response.addHeader(HttpHeaders.SET_COOKIE,
                RefreshCookies.csrf(RefreshCookies.newCsrfToken(), maxAge).toString());
        response.setHeader(HttpHeaders.CACHE_CONTROL, "no-store");

        // The login session only carried OAuth state; drop it so no server session outlives the login.
        var httpSession = request.getSession(false);
        if (httpSession != null) {
            httpSession.invalidate();
        }
        response.sendRedirect(webOrigin + "/");
    }
}
