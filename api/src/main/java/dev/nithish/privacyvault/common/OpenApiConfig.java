package dev.nithish.privacyvault.common;

import io.swagger.v3.oas.models.Components;
import io.swagger.v3.oas.models.OpenAPI;
import io.swagger.v3.oas.models.info.Info;
import io.swagger.v3.oas.models.security.SecurityRequirement;
import io.swagger.v3.oas.models.security.SecurityScheme;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * OpenAPI description served at /v3/api-docs, Swagger UI at /swagger-ui.html (public: it describes the API, it
 * exposes no data). Every /api/v1 operation requires the RS256 access token as a bearer header; the few
 * cookie-authenticated /auth endpoints and the JWKS endpoint say so on their own operations.
 */
@Configuration
public class OpenApiConfig {

    public static final String BEARER = "bearer-jwt";

    @Bean
    OpenAPI privacyVaultOpenApi() {
        return new OpenAPI()
                .info(new Info()
                        .title("PrivacyVault API")
                        .version("v1")
                        .description("""
                                GDPR privacy portal: consents, data export and erasure requests (Art. 15, 17, 20), \
                                sessions and an activity log. Sign in with GitHub at /oauth2/authorization/github; \
                                the web app then holds a 15-minute access token (send it as `Authorization: \
                                Bearer <token>`) and renews it with the HttpOnly refresh cookie at \
                                POST /api/v1/auth/refresh. Errors are RFC 7807 problem details."""))
                .components(new Components().addSecuritySchemes(BEARER, new SecurityScheme()
                        .type(SecurityScheme.Type.HTTP).scheme("bearer").bearerFormat("JWT")
                        .description("RS256 access token, 15 minutes. Claims: sub (user id), role, sid. No PII.")))
                .addSecurityItem(new SecurityRequirement().addList(BEARER));
    }
}
