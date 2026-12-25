package dev.nithish.privacyvault.auth.jwt;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import org.junit.jupiter.api.Test;

/** Env-var key formats (FR-1.6) and fail-fast behaviour. Messages must never leak key material. */
class JwtKeysTest {

    static final java.security.KeyPair PAIR = TestJwtKeys.newPair();

    static String pem(String label, byte[] der) {
        String body = Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII)).encodeToString(der);
        return "-----BEGIN " + label + "-----\n" + body + "\n-----END " + label + "-----\n";
    }

    final String privPem = pem("PRIVATE KEY", PAIR.getPrivate().getEncoded());
    final String pubPem = pem("PUBLIC KEY", PAIR.getPublic().getEncoded());

    @Test
    void acceptsPlainPem() {
        assertThat(JwtKeys.fromEncoded(privPem, pubPem, null).currentKeyId()).isNotBlank();
    }

    @Test
    void acceptsSingleLinePemWithLiteralBackslashN() {
        var oneLine = privPem.replace("\n", "\\n");
        var pubOneLine = pubPem.replace("\n", "\\n");
        assertThat(JwtKeys.fromEncoded(oneLine, pubOneLine, null)).isNotNull();
    }

    @Test
    void acceptsBase64OfPemAndRawDer() {
        var b64Pem = Base64.getEncoder().encodeToString(privPem.getBytes(StandardCharsets.US_ASCII));
        var b64PubPem = Base64.getEncoder().encodeToString(pubPem.getBytes(StandardCharsets.US_ASCII));
        assertThat(JwtKeys.fromEncoded(b64Pem, b64PubPem, null)).isNotNull();

        var derPriv = Base64.getEncoder().encodeToString(PAIR.getPrivate().getEncoded());
        var derPub = Base64.getEncoder().encodeToString(PAIR.getPublic().getEncoded());
        assertThat(JwtKeys.fromEncoded(derPriv, derPub, null)).isNotNull();
    }

    @Test
    void keyIdIsStableAndDerivedFromThePublicKey() {
        var a = JwtKeys.fromEncoded(privPem, pubPem, null);
        var b = JwtKeys.fromEncoded(privPem, pubPem, null);
        assertThat(a.currentKeyId()).isEqualTo(b.currentKeyId());
        assertThat(a.currentKeyId()).isNotEqualTo(TestJwtKeys.keys(TestJwtKeys.newPair()).currentKeyId());
    }

    @Test
    void previousPublicKeyIsPublishedButDoesNotSign() {
        var old = TestJwtKeys.newPair();
        var keys = JwtKeys.fromEncoded(privPem, pubPem, pem("PUBLIC KEY", old.getPublic().getEncoded()));
        assertThat(keys.publicJwkSet().getKeys()).hasSize(2);
        assertThat(keys.publicJwkSet().getKeys().get(0).getKeyID()).isEqualTo(keys.currentKeyId());
    }

    @Test
    void missingKeysFailFast() {
        assertThatThrownBy(() -> JwtKeys.fromEncoded("", pubPem, null)).hasMessageContaining("PV_JWT_PRIVATE_KEY");
        assertThatThrownBy(() -> JwtKeys.fromEncoded(privPem, " ", null)).hasMessageContaining("PV_JWT_PUBLIC_KEY");
    }

    @Test
    void mismatchedPairIsRejected() {
        var other = pem("PUBLIC KEY", TestJwtKeys.newPair().getPublic().getEncoded());
        assertThatThrownBy(() -> JwtKeys.fromEncoded(privPem, other, null)).hasMessageContaining("does not match");
    }

    @Test
    void pkcs1KeyGetsAHelpfulError() {
        var pkcs1 = "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----";
        assertThatThrownBy(() -> JwtKeys.fromEncoded(pkcs1, pubPem, null)).hasMessageContaining("PKCS#1");
    }

    @Test
    void garbageIsRejectedWithoutEchoingTheValue() {
        var secretLooking = "super-secret-value-12345";
        assertThatThrownBy(() -> JwtKeys.fromEncoded(secretLooking, pubPem, null))
                .isInstanceOf(IllegalStateException.class)
                .message().doesNotContain(secretLooking);
    }
}
