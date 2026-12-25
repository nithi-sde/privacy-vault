package dev.nithish.privacyvault.crypto;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.nithish.privacyvault.auth.UserProvisioningService;
import dev.nithish.privacyvault.support.IntegrationTestSupport;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;

/** FR-5.1, 5.2, 5.5 against real Postgres: wrapped keys at rest, per-user isolation, crypto-shredding. */
class DataKeyIntegrationTest extends IntegrationTestSupport {

    @Autowired DataKeyService keys;
    @Autowired FieldCrypto crypto;
    @Autowired UserProvisioningService provisioning;
    @Autowired JdbcTemplate jdbc;

    private UUID newUser(long githubId) {
        UUID id = provisioning.loginGithubUser(githubId).getId();
        keys.ensureKey(id);
        return id;
    }

    @Test
    void ensureKeyIsIdempotentAndOnlyTheWrappedKeyIsStored() {
        UUID user = newUser(5001);
        String wrapped = jdbc.queryForObject("select wrapped_data_key from user_keys where user_id = ?",
                String.class, user);
        keys.ensureKey(user);

        assertThat(jdbc.queryForObject("select wrapped_data_key from user_keys where user_id = ?", String.class, user))
                .isEqualTo(wrapped); // not replaced: that would make existing data unreadable
        assertThat(java.util.Base64.getDecoder().decode(wrapped)).hasSize(12 + 32 + 16);
        assertThat(keys.keyFor(user).getEncoded()).hasSize(32);
    }

    @Test
    void fieldRoundTripAndEachUserHasADifferentKey() {
        UUID a = newUser(5002);
        UUID b = newUser(5003);
        String ct = crypto.encrypt(a, "Alice Example");

        assertThat(ct).startsWith("v1:" + a + ":").doesNotContain("Alice");
        assertThat(crypto.decrypt(ct)).isEqualTo("Alice Example");
        assertThat(keys.keyFor(a).getEncoded()).isNotEqualTo(keys.keyFor(b).getEncoded());
        // Relabel A's ciphertext as B's: B's key + B's AAD cannot open it.
        assertThatThrownBy(() -> crypto.decrypt(ct.replace(a.toString(), b.toString())))
                .isInstanceOf(CryptoException.class);
    }

    @Test
    void afterShreddingNothingOfThatUserCanBeDecryptedAgain() {
        UUID user = newUser(5004);
        String ct = crypto.encrypt(user, "alice@example.com");
        assertThat(crypto.decrypt(ct)).isEqualTo("alice@example.com"); // also warms the cache

        keys.shred(user);

        assertThat(jdbc.queryForObject("select count(*) from user_keys where user_id = ?", Integer.class, user)).isZero();
        assertThatThrownBy(() -> crypto.decrypt(ct)).isInstanceOf(KeyShreddedException.class);
    }
}
