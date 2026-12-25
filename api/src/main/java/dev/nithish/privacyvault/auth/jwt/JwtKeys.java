package dev.nithish.privacyvault.auth.jwt;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

/**
 * The RS256 key material (FR-1.3, FR-1.6). One current key pair signs; an optional previous public key is
 * still accepted for verification and published in the JWKS, so keys can be rotated without logging
 * everyone out: deploy new pair + old public key as PREVIOUS, wait 15 min (access token lifetime), drop it.
 *
 * Keys are read from the environment only. Error messages never contain key material.
 */
public final class JwtKeys {

    private static final int MIN_BITS = 2048;

    private final RSAPrivateKey signingKey;
    private final List<RSAPublicKey> publicKeys; // current first

    public JwtKeys(RSAPrivateKey signingKey, RSAPublicKey current, RSAPublicKey previous) {
        requireStrong(current, "current public key");
        if (!(signingKey instanceof RSAPrivateCrtKey crt) || !crt.getModulus().equals(current.getModulus())) {
            throw new IllegalStateException("JWT private key does not match the public key.");
        }
        this.signingKey = signingKey;
        var keys = new ArrayList<RSAPublicKey>();
        keys.add(current);
        if (previous != null) {
            requireStrong(previous, "previous public key");
            keys.add(previous);
        }
        this.publicKeys = List.copyOf(keys);
    }

    /**
     * Each value may be: a PEM (PKCS#8 private / X.509 public) with real or literal "\n" line breaks, the
     * base64 of such a PEM (convenient for one-line env vars), or the base64 of the raw DER.
     */
    public static JwtKeys fromEncoded(String privateKey, String publicKey, String previousPublicKey) {
        RSAPrivateKey priv = parsePrivate(privateKey);
        RSAPublicKey pub = parsePublic(publicKey, "PV_JWT_PUBLIC_KEY");
        RSAPublicKey prev = previousPublicKey == null || previousPublicKey.isBlank()
                ? null : parsePublic(previousPublicKey, "PV_JWT_PUBLIC_KEY_PREVIOUS");
        return new JwtKeys(priv, pub, prev);
    }

    public RSAPrivateKey signingKey() {
        return signingKey;
    }

    public String currentKeyId() {
        return keyId(publicKeys.get(0));
    }

    /** Public parts only. Safe to serve. */
    public JWKSet publicJwkSet() {
        var jwks = new ArrayList<com.nimbusds.jose.jwk.JWK>();
        for (RSAPublicKey k : publicKeys) {
            jwks.add(new RSAKey.Builder(k)
                    .keyUse(KeyUse.SIGNATURE)
                    .algorithm(JWSAlgorithm.RS256)
                    .keyID(keyId(k))
                    .build());
        }
        return new JWKSet(jwks);
    }

    /** kid = base64url(SHA-256(SubjectPublicKeyInfo)), so it is derived, never configured. */
    static String keyId(RSAPublicKey key) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(key.getEncoded());
            return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private static void requireStrong(RSAPublicKey key, String what) {
        BigInteger n = key.getModulus();
        if (n.bitLength() < MIN_BITS) {
            throw new IllegalStateException("JWT " + what + " must be at least " + MIN_BITS + " bits.");
        }
    }

    private static RSAPrivateKey parsePrivate(String raw) {
        byte[] der = toDer(raw, "PV_JWT_PRIVATE_KEY");
        try {
            return (RSAPrivateKey) KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(der));
        } catch (GeneralSecurityException | ClassCastException e) {
            throw new IllegalStateException("PV_JWT_PRIVATE_KEY is not a valid PKCS#8 RSA private key.");
        }
    }

    private static RSAPublicKey parsePublic(String raw, String name) {
        byte[] der = toDer(raw, name);
        try {
            return (RSAPublicKey) KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(der));
        } catch (GeneralSecurityException | ClassCastException e) {
            throw new IllegalStateException(name + " is not a valid X.509 RSA public key.");
        }
    }

    private static byte[] toDer(String raw, String name) {
        if (raw == null || raw.isBlank()) {
            throw new IllegalStateException(name + " is not set.");
        }
        String s = raw.trim().replace("\\n", "\n");
        try {
            if (!s.contains("-----BEGIN")) {
                byte[] decoded = Base64.getMimeDecoder().decode(s);
                String asText = new String(decoded, StandardCharsets.ISO_8859_1);
                if (!asText.contains("-----BEGIN")) {
                    return decoded; // raw DER
                }
                s = asText;
            }
            if (s.contains("BEGIN RSA PRIVATE KEY")) {
                throw new IllegalStateException(name + " is PKCS#1. Convert it: "
                        + "openssl pkcs8 -topk8 -nocrypt -in private.pem -out private-pkcs8.pem");
            }
            String body = s.replaceAll("-----[A-Z ]+-----", "").replaceAll("\\s", "");
            return Base64.getDecoder().decode(body);
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException(name + " is not valid base64/PEM.");
        }
    }
}
