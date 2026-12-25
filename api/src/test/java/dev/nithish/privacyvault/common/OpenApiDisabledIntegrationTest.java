package dev.nithish.privacyvault.common;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import dev.nithish.privacyvault.support.IntegrationTestSupport;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

/** PV_API_DOCS_ENABLED=false switches the docs off completely. */
@TestPropertySource(properties = "PV_API_DOCS_ENABLED=false")
class OpenApiDisabledIntegrationTest extends IntegrationTestSupport {

    @Autowired MockMvc mvc;

    @Test
    void neitherTheSpecNorTheUiIsServed() throws Exception {
        mvc.perform(get("/v3/api-docs")).andExpect(status().isNotFound());
        mvc.perform(get("/swagger-ui/index.html")).andExpect(status().isNotFound());
    }
}
