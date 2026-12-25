package dev.nithish.privacyvault;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

@Tag("integration") // needs Docker; excluded locally, run in CI with -Pci
@SpringBootTest
@AutoConfigureMockMvc
@Testcontainers
class PrivacyVaultApplicationTests {

    @Container
    static PostgreSQLContainer<?> postgres = new PostgreSQLContainer<>("postgres:16");

    @Container
    static GenericContainer<?> redis = new GenericContainer<>("redis:7").withExposedPorts(6379);

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) {
        r.add("DATABASE_URL", postgres::getJdbcUrl);
        r.add("DATABASE_USER", postgres::getUsername);
        r.add("DATABASE_PASSWORD", postgres::getPassword);
        var keys = dev.nithish.privacyvault.auth.jwt.TestJwtKeys.newPair();
        r.add("PV_JWT_PRIVATE_KEY", () -> java.util.Base64.getEncoder().encodeToString(keys.getPrivate().getEncoded()));
        r.add("PV_JWT_PUBLIC_KEY", () -> java.util.Base64.getEncoder().encodeToString(keys.getPublic().getEncoded()));
        r.add("REDIS_URL", () -> "redis://" + redis.getHost() + ":" + redis.getMappedPort(6379));
    }

    @Autowired MockMvc mvc;
    @Autowired JdbcTemplate jdbc;

    @Test
    void flywayAppliedV1AndUsersTableExists() {
        Integer n = jdbc.queryForObject("select count(*) from users", Integer.class);
        assertThat(n).isNotNull();
    }

    @Autowired dev.nithish.privacyvault.auth.UserProvisioningService provisioning;

    @Test
    void repeatLoginReusesTheSameRow() {
        var first = provisioning.loginGithubUser(123456L);
        var second = provisioning.loginGithubUser(123456L);
        assertThat(second.getId()).isEqualTo(first.getId());
        Integer rows = jdbc.queryForObject("select count(*) from users where github_id = 123456", Integer.class);
        assertThat(rows).isEqualTo(1);
        // No plaintext PII is stored at this stage.
        assertThat(jdbc.queryForObject("select email_enc is null and name_enc is null from users where github_id = 123456", Boolean.class)).isTrue();
    }

    @Autowired dev.nithish.privacyvault.auth.RefreshTokenService refreshTokens;

    @Test
    void reuseOfARotatedRefreshTokenRevokesTheFamilyAndTheRevocationIsCommitted() {
        var user = provisioning.loginGithubUser(987654L);
        var first = refreshTokens.issue(user.getId(), java.util.UUID.randomUUID());
        var second = refreshTokens.rotate(first.rawToken());

        // Replay of the first token: rejected, and (noRollbackFor) the family revocation must persist.
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> refreshTokens.rotate(first.rawToken()))
                .isInstanceOf(dev.nithish.privacyvault.auth.InvalidRefreshTokenException.class);
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> refreshTokens.rotate(second.rawToken()))
                .isInstanceOf(dev.nithish.privacyvault.auth.InvalidRefreshTokenException.class);

        assertThat(jdbc.queryForObject(
                "select count(*) from refresh_tokens where user_id = ? and revoked_at is null",
                Integer.class, user.getId())).isZero();
        assertThat(jdbc.queryForObject(
                "select count(*) from refresh_tokens where token_hash in (?, ?)",
                Integer.class, first.rawToken(), second.rawToken())).isZero(); // only hashes are stored
    }

    @Test
    void healthIsOpenAndEverythingElseDenied() throws Exception {
        mvc.perform(get("/actuator/health")).andExpect(status().isOk());
        mvc.perform(get("/api/v1/anything")).andExpect(status().isUnauthorized());
    }
}
