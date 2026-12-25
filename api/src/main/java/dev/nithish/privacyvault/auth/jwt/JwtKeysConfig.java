package dev.nithish.privacyvault.auth.jwt;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/** Loads the signing keys from the environment. Startup fails fast if they are missing or invalid. */
@Configuration
public class JwtKeysConfig {

    @Bean
    JwtKeys jwtKeys(@Value("${PV_JWT_PRIVATE_KEY:}") String privateKey,
            @Value("${PV_JWT_PUBLIC_KEY:}") String publicKey,
            @Value("${PV_JWT_PUBLIC_KEY_PREVIOUS:}") String previousPublicKey) {
        return JwtKeys.fromEncoded(privateKey, publicKey, previousPublicKey);
    }
}
