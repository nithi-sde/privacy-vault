package dev.nithish.privacyvault.auth.jwt;

import static org.assertj.core.api.Assertions.assertThat;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jwt.SignedJWT;
import dev.nithish.privacyvault.auth.Role;
import java.security.KeyPair;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;

/** No Spring, no DB, no Docker. FR-1.3: RS256, 15 min, claims sub/role/sid, no PII. */
class AccessTokenServiceTest {

    static final Instant NOW = Instant.parse("2026-12-15T10:00:00Z");
    final KeyPair pair = TestJwtKeys.newPair();
    final JwtKeys keys = TestJwtKeys.keys(pair);
    final AccessTokenService service =
            new AccessTokenService(keys, Clock.fixed(NOW, ZoneOffset.UTC), "https://api.example.test");

    @Test
    void tokenIsRs256SignedWithOurKeyAndExpiresInFifteenMinutes() throws Exception {
        var user = UUID.randomUUID();
        var sid = UUID.randomUUID();

        var issued = service.issue(user, Role.USER, sid);
        var jwt = SignedJWT.parse(issued.token());

        assertThat(jwt.getHeader().getAlgorithm()).isEqualTo(JWSAlgorithm.RS256);
        assertThat(jwt.getHeader().getKeyID()).isEqualTo(keys.currentKeyId());
        assertThat(jwt.verify(new RSASSAVerifier((RSAPublicKey) pair.getPublic()))).isTrue();
        assertThat(jwt.getJWTClaimsSet().getIssueTime().toInstant()).isEqualTo(NOW);
        assertThat(jwt.getJWTClaimsSet().getExpirationTime().toInstant()).isEqualTo(NOW.plusSeconds(15 * 60));
        assertThat(issued.expiresInSeconds()).isEqualTo(900);
    }

    @Test
    void claimsAreExactlySubRoleSidAndStandardOnes_noPii() throws Exception {
        var user = UUID.randomUUID();
        var sid = UUID.randomUUID();

        var claims = SignedJWT.parse(service.issue(user, Role.PRIVACY_ADMIN, sid).token()).getJWTClaimsSet();

        assertThat(claims.getSubject()).isEqualTo(user.toString());
        assertThat(claims.getStringClaim("role")).isEqualTo("PRIVACY_ADMIN");
        assertThat(claims.getStringClaim("sid")).isEqualTo(sid.toString());
        assertThat(claims.getClaims().keySet())
                .isEqualTo(Set.of("iss", "sub", "role", "sid", "iat", "exp", "jti"));
    }

    @Test
    void everyTokenHasAFreshJti() throws Exception {
        var user = UUID.randomUUID();
        var sid = UUID.randomUUID();
        var a = SignedJWT.parse(service.issue(user, Role.USER, sid).token()).getJWTClaimsSet().getJWTID();
        var b = SignedJWT.parse(service.issue(user, Role.USER, sid).token()).getJWTClaimsSet().getJWTID();
        assertThat(a).isNotEqualTo(b);
    }
}
