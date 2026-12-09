package dev.nithish.privacyvault.common;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.containsString;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/** Standalone (no Spring context, no Docker): exercises the error handler and request-id filter. */
class ErrorHandlingTest {

    @RestController
    static class Boom {
        @GetMapping("/boom")
        String boom() {
            throw new IllegalStateException("secret-internal-detail jdbc:postgresql://host/db");
        }
    }

    MockMvc mvc;

    @BeforeEach
    void setUp() {
        mvc = MockMvcBuilders.standaloneSetup(new Boom())
                .setControllerAdvice(new GlobalExceptionHandler())
                .addFilters(new RequestIdFilter())
                .build();
    }

    @Test
    void unexpectedErrorIsGenericProblemDetailWithRequestId() throws Exception {
        mvc.perform(get("/boom"))
                .andExpect(status().isInternalServerError())
                .andExpect(content().contentTypeCompatibleWith("application/problem+json"))
                .andExpect(jsonPath("$.detail").value("An unexpected error occurred."))
                .andExpect(jsonPath("$.requestId").exists())
                .andExpect(content().string(not(containsString("secret-internal-detail"))));
    }

    @Test
    void unknownRouteIs404ProblemDetail() throws Exception {
        mvc.perform(get("/nope"))
                .andExpect(status().isNotFound())
                .andExpect(content().contentTypeCompatibleWith("application/problem+json"))
                .andExpect(jsonPath("$.requestId").exists());
    }

    @Test
    void safeIncomingRequestIdIsEchoed() throws Exception {
        mvc.perform(get("/boom").header("X-Request-Id", "abc-123"))
                .andExpect(header().string("X-Request-Id", "abc-123"))
                .andExpect(jsonPath("$.requestId").value("abc-123"));
    }

    @Test
    void unsafeIncomingRequestIdIsReplaced() throws Exception {
        String evil = "x\",\"admin\":true";
        String id = mvc.perform(get("/boom").header("X-Request-Id", evil))
                .andReturn().getResponse().getHeader("X-Request-Id");
        assertThat(id).isNotEqualTo(evil).matches("[A-Za-z0-9-]{36}");
    }
}
