package dev.nithish.privacyvault.auth.jwt;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import dev.nithish.privacyvault.auth.Role;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

/**
 * Issues the 15-minute RS256 access JWT (FR-1.3). Claims are exactly sub (user id), role, sid (session id)
 * plus the standard iss/iat/exp/jti. No PII ever goes in a token (security rule 1).
 */
@Service
public class AccessTokenService {

    public static final Duration TTL = Duration.ofMinutes(15);

    public record IssuedAccessToken(String token, Instant expiresAt, long expiresInSeconds) {
    }

    private final JwtKeys keys;
    private final Clock clock;
    private final String issuer;
    private final RSASSASigner signer;

    public AccessTokenService(JwtKeys keys, Clock clock,
            @Value("${PV_API_BASE_URL:http://localhost:8080}") String issuer) {
        this.keys = keys;
        this.clock = clock;
        this.issuer = issuer;
        this.signer = new RSASSASigner(keys.signingKey());
    }

    public IssuedAccessToken issue(UUID userId, Role role, UUID sessionId) {
        Instant now = clock.instant();
        Instant exp = now.plus(TTL);
        var claims = new JWTClaimsSet.Builder()
                .issuer(issuer)
                .subject(userId.toString())
                .claim("role", role.name())
                .claim("sid", sessionId.toString())
                .issueTime(Date.from(now))
                .expirationTime(Date.from(exp))
                .jwtID(UUID.randomUUID().toString())
                .build();
        var header = new JWSHeader.Builder(JWSAlgorithm.RS256)
                .keyID(keys.currentKeyId())
                .type(JOSEObjectType.JWT)
                .build();
        var jwt = new SignedJWT(header, claims);
        try {
            jwt.sign(signer);
        } catch (JOSEException e) {
            throw new IllegalStateException("Could not sign access token", e);
        }
        return new IssuedAccessToken(jwt.serialize(), exp, TTL.toSeconds());
    }
}
