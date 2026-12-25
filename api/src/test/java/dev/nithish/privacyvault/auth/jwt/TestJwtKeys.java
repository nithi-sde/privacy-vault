package dev.nithish.privacyvault.auth.jwt;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;

/** Keys are generated per test run; no key material is ever committed. */
public final class TestJwtKeys {

    private TestJwtKeys() {
    }

    public static KeyPair newPair() {
        try {
            KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
            gen.initialize(2048);
            return gen.generateKeyPair();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    public static JwtKeys keys(KeyPair pair) {
        return new JwtKeys((RSAPrivateKey) pair.getPrivate(), (RSAPublicKey) pair.getPublic(), null);
    }

    /** Import into slice tests that need a JwtKeys bean without reading the environment. */
    @TestConfiguration
    public static class Config {
        @Bean
        JwtKeys jwtKeys() {
            return keys(newPair());
        }
    }
}
