package dev.nithish.privacyvault.common;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import dev.nithish.privacyvault.support.IntegrationTestSupport;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.web.servlet.MockMvc;

/** Public API docs: the description is open, the API it describes is not. */
class OpenApiIntegrationTest extends IntegrationTestSupport {

    @Autowired MockMvc mvc;

    @Test
    void theOpenApiSpecIsServedWithoutLoginAndDescribesTheApi() throws Exception {
        mvc.perform(get("/v3/api-docs"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.info.title").value("PrivacyVault API"))
                .andExpect(jsonPath("$.paths['/api/v1/dsar']").exists())
                .andExpect(jsonPath("$.paths['/api/v1/admin/dsar/deadlines']").exists())
                .andExpect(jsonPath("$.components.securitySchemes['bearer-jwt'].scheme").value("bearer"))
                .andExpect(jsonPath("$.security[0]['bearer-jwt']").exists())
                // cookie-authenticated and public operations do not claim to need the bearer token
                .andExpect(jsonPath("$.paths['/api/v1/auth/refresh'].post.security").isEmpty())
                .andExpect(jsonPath("$.paths['/.well-known/jwks.json'].get.security").isEmpty());
    }

    @Test
    void swaggerUiIsReachable() throws Exception {
        mvc.perform(get("/swagger-ui.html")).andExpect(status().is3xxRedirection());
        mvc.perform(get("/swagger-ui/index.html")).andExpect(status().isOk());
    }

    @Test
    void theApiItselfStillNeedsAToken() throws Exception {
        mvc.perform(get("/api/v1/dsar")).andExpect(status().isUnauthorized());
    }
}
