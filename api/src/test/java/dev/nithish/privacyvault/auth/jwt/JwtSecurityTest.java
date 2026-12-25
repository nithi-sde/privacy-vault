package dev.nithish.privacyvault.auth.jwt;

import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.hasKey;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.PlainJWT;
import com.nimbusds.jwt.SignedJWT;
import dev.nithish.privacyvault.auth.GithubOAuth2UserService;
import dev.nithish.privacyvault.auth.MeController;
import dev.nithish.privacyvault.auth.Role;
import dev.nithish.privacyvault.auth.UserProvisioningService;
import dev.nithish.privacyvault.common.ClockConfig;
import dev.nithish.privacyvault.common.SecurityConfig;
import java.security.interfaces.RSAPrivateKey;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** No DB, no Docker. Proves the resource server accepts only well-formed tokens signed by our key. */
@WebMvcTest({MeController.class, JwksController.class, JwtSecurityTest.AdminProbe.class})
@Import({dev.nithish.privacyvault.support.SliceTestSupport.class, SecurityConfig.class, GithubOAuth2UserService.class, dev.nithish.privacyvault.auth.LoginSuccessHandler.class, JwtDecoderConfig.class, ClockConfig.class,
        TestJwtKeys.Config.class, AccessTokenService.class, JwtSecurityTest.AdminProbe.class})
class JwtSecurityTest {

    @RestController
    @RequestMapping("/api/v1/test")
    static class AdminProbe {
        @GetMapping("/admin")
        @PreAuthorize("hasRole('PRIVACY_ADMIN')")
        String admin() {
            return "ok";
        }
    }

    @Autowired MockMvc mvc;
    @Autowired JwtKeys keys;
    @Autowired AccessTokenService tokens;
    @MockitoBean UserProvisioningService provisioning;
    @MockitoBean dev.nithish.privacyvault.auth.RefreshTokenService refreshTokens;

    private String bearer(Role role) {
        return "Bearer " + tokens.issue(UUID.randomUUID(), role, UUID.randomUUID()).token();
    }

    private String sign(JWTClaimsSet claims, RSAPrivateKey key, String kid) throws Exception {
        var jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(kid).build(), claims);
        jwt.sign(new RSASSASigner(key));
        return "Bearer " + jwt.serialize();
    }

    private JWTClaimsSet.Builder validClaims() {
        return new JWTClaimsSet.Builder()
                .issuer("http://localhost:8080")
                .subject(UUID.randomUUID().toString())
                .claim("role", "USER")
                .claim("sid", UUID.randomUUID().toString())
                .issueTime(new Date())
                .expirationTime(Date.from(Instant.now().plus(Duration.ofMinutes(5))));
    }

    @Test
    void noTokenIs401() throws Exception {
        mvc.perform(get("/api/v1/me")).andExpect(status().isUnauthorized());
    }

    @Test
    void validTokenIs200AndReturnsOnlyIdAndRole() throws Exception {
        mvc.perform(get("/api/v1/me").header("Authorization", bearer(Role.USER)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.role").value("USER"))
                .andExpect(jsonPath("$.id").exists())
                .andExpect(jsonPath("$.*", hasSize(2)));
    }

    @Test
    void expiredTokenIs401() throws Exception {
        var past = new AccessTokenService(keys, Clock.fixed(Instant.now().minus(Duration.ofHours(1)),
                java.time.ZoneOffset.UTC), "http://localhost:8080");
        var token = past.issue(UUID.randomUUID(), Role.USER, UUID.randomUUID()).token();
        mvc.perform(get("/api/v1/me").header("Authorization", "Bearer " + token))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void tokenSignedByAnotherKeyIs401_evenWithOurKid() throws Exception {
        var attacker = TestJwtKeys.newPair();
        var forgedOwnKid = sign(validClaims().build(), (RSAPrivateKey) attacker.getPrivate(), keys.currentKeyId());
        var forgedOtherKid = sign(validClaims().build(), (RSAPrivateKey) attacker.getPrivate(), "attacker-kid");
        mvc.perform(get("/api/v1/me").header("Authorization", forgedOwnKid)).andExpect(status().isUnauthorized());
        mvc.perform(get("/api/v1/me").header("Authorization", forgedOtherKid)).andExpect(status().isUnauthorized());
    }

    @Test
    void algNoneIs401() throws Exception {
        var plain = new PlainJWT(validClaims().build()).serialize();
        mvc.perform(get("/api/v1/me").header("Authorization", "Bearer " + plain))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void hs256SignedWithThePublicKeyAsSecretIs401() throws Exception {
        // Classic algorithm-confusion attack: use the published public key bytes as an HMAC secret.
        byte[] secret = java.util.Arrays.copyOf(keys.publicJwkSet().getKeys().get(0).toRSAKey()
                .toRSAPublicKey().getEncoded(), 64);
        var jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.HS256).keyID(keys.currentKeyId()).build(),
                validClaims().build());
        jwt.sign(new MACSigner(secret));
        mvc.perform(get("/api/v1/me").header("Authorization", "Bearer " + jwt.serialize()))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void wrongIssuerIs401() throws Exception {
        var token = sign(validClaims().issuer("https://evil.example").build(), keys.signingKey(),
                keys.currentKeyId());
        mvc.perform(get("/api/v1/me").header("Authorization", token)).andExpect(status().isUnauthorized());
    }

    @Test
    void missingSidOrUnknownRoleOrNonUuidSubjectIs401() throws Exception {
        var noSid = new JWTClaimsSet.Builder(validClaims().build()).claim("sid", null).build();
        var badRole = new JWTClaimsSet.Builder(validClaims().build()).claim("role", "ROOT").build();
        var badSub = new JWTClaimsSet.Builder(validClaims().build()).subject("alice@example.com").build();
        for (var claims : new JWTClaimsSet[] {noSid, badRole, badSub}) {
            mvc.perform(get("/api/v1/me").header("Authorization",
                    sign(claims, keys.signingKey(), keys.currentKeyId()))).andExpect(status().isUnauthorized());
        }
    }

    @Test
    void wrongRoleIs403AndRightRoleIs200() throws Exception {
        mvc.perform(get("/api/v1/test/admin").header("Authorization", bearer(Role.USER)))
                .andExpect(status().isForbidden());
        mvc.perform(get("/api/v1/test/admin").header("Authorization", bearer(Role.PRIVACY_ADMIN)))
                .andExpect(status().isOk());
    }

    @Test
    void unknownPathsAreDeniedEvenWithAValidToken() throws Exception {
        mvc.perform(get("/internal/secret").header("Authorization", bearer(Role.SUPER_ADMIN)))
                .andExpect(status().isForbidden());
    }

    @Test
    void jwksIsPublicAndExposesNoPrivateParameters() throws Exception {
        mvc.perform(get("/.well-known/jwks.json"))
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", org.hamcrest.Matchers.containsString("public")))
                .andExpect(jsonPath("$.keys", hasSize(1)))
                .andExpect(jsonPath("$.keys[0].kty").value("RSA"))
                .andExpect(jsonPath("$.keys[0].alg").value("RS256"))
                .andExpect(jsonPath("$.keys[0].use").value("sig"))
                .andExpect(jsonPath("$.keys[0].kid").value(keys.currentKeyId()))
                .andExpect(jsonPath("$.keys[0]", not(hasKey("d"))))
                .andExpect(jsonPath("$.keys[0]", not(hasKey("p"))))
                .andExpect(jsonPath("$.keys[0]", not(hasKey("q"))))
                .andExpect(jsonPath("$.keys[0]", not(hasKey("dp"))))
                .andExpect(jsonPath("$.keys[0]", not(hasKey("dq"))))
                .andExpect(jsonPath("$.keys[0]", not(hasKey("qi"))));
    }
}
