package dev.nithish.privacyvault.crypto;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/** Keys from the environment only (rule 11). Startup fails fast if they are missing or malformed. */
@Configuration
public class CryptoConfig {

    @Bean
    MasterKey masterKey(@Value("${PV_MASTER_KEY:}") String value) {
        return MasterKey.fromBase64(value, "PV_MASTER_KEY");
    }

    @Bean
    EmailHmac emailHmac(@Value("${PV_HMAC_KEY:}") String value) {
        return new EmailHmac(MasterKey.decode32(value, "PV_HMAC_KEY"));
    }
}
