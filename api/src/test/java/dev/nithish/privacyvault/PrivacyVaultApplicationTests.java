package dev.nithish.privacyvault;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;

class PrivacyVaultApplicationTests extends dev.nithish.privacyvault.support.IntegrationTestSupport {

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
    @Autowired dev.nithish.privacyvault.session.SessionService sessions;

    @Test
    void reuseOfARotatedRefreshTokenRevokesTheFamilyAndTheRevocationIsCommitted() {
        var user = provisioning.loginGithubUser(987654L);
        var session = sessions.create(user.getId(), "Test", "127.0.0.0");
        var first = refreshTokens.issue(user.getId(), session.id());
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
