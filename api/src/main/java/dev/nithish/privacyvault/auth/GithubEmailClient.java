package dev.nithish.privacyvault.auth;

import java.util.List;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;

/**
 * GitHub returns a user's email in /user only if it is public. With the user:email scope, /user/emails gives
 * the primary verified address. Outbound traffic goes only to this fixed GitHub URL (A10 SSRF: no user-supplied
 * URLs are ever fetched).
 */
@Component
public class GithubEmailClient {

    private static final Logger log = LoggerFactory.getLogger(GithubEmailClient.class);

    record GithubEmail(String email, boolean primary, boolean verified) {
    }

    private final RestClient http;

    public GithubEmailClient(RestClient.Builder builder) {
        this.http = builder.baseUrl("https://api.github.com").build();
    }

    /** Never throws: a missing email must not block login. Nothing about the response is logged. */
    public Optional<String> primaryVerifiedEmail(String accessToken) {
        try {
            List<GithubEmail> emails = http.get().uri("/user/emails")
                    .header(HttpHeaders.AUTHORIZATION, "Bearer " + accessToken)
                    .header(HttpHeaders.ACCEPT, "application/vnd.github+json")
                    .retrieve()
                    .body(new org.springframework.core.ParameterizedTypeReference<List<GithubEmail>>() { });
            if (emails == null) {
                return Optional.empty();
            }
            return emails.stream().filter(e -> e.primary() && e.verified()).map(GithubEmail::email).findFirst();
        } catch (RuntimeException e) {
            log.warn("Could not fetch GitHub email ({})", e.getClass().getSimpleName());
            return Optional.empty();
        }
    }
}
