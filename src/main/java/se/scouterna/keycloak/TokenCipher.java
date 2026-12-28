package se.scouterna.keycloak;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.Map;

/**
 * Encrypts tokens that are stored in the database. Pure JDK, no Keycloak classes.
 *
 * <p>Format: {@code v1.<kid>.<base64url(iv | ciphertext | tag)>}, AES-256-GCM with a random 96-bit IV per value. The AES
 * key is HKDF-SHA256 of {@value #ACTIVE}; {@value #PREVIOUS} only decrypts, so that a key can be rotated. The caller
 * names the context of a value (what it is, and whose): it is authenticated with the version and the key id, so a value
 * copied to another place does not decrypt there.
 */
public final class TokenCipher {

    public static final String ACTIVE = "SCOUTID_TOKEN_KEY";
    public static final String PREVIOUS = "SCOUTID_TOKEN_KEY_PREVIOUS";

    private static final String VERSION = "v1";
    private static final String HKDF_INFO = "scoutid token encryption v1";
    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int IV_BYTES = 12;
    private static final int TAG_BITS = 128;
    private static final Base64.Encoder B64 = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder B64D = Base64.getUrlDecoder();

    private final EnvSecrets secrets;
    private final SecureRandom random = new SecureRandom();

    TokenCipher(Map<String, String> env) {
        this.secrets = new EnvSecrets(env, ACTIVE, PREVIOUS, "token");
    }

    public static TokenCipher fromEnvironment() {
        return new TokenCipher(System.getenv());
    }

    /** False when no usable active key is configured: then nothing can be encrypted or decrypted. */
    public boolean configured() {
        return secrets.activeKid() != null;
    }

    /** Whether the value is in this class's format, as opposed to a token stored in clear text by an older version. */
    public static boolean isEncrypted(String value) {
        return value.startsWith(VERSION + ".");
    }

    /** A decrypted value; {@code previousKey} when it should be encrypted again with the active key. */
    public record Decrypted(String token, boolean previousKey) {
        @Override
        public String toString() {
            return "Decrypted[previousKey=" + previousKey + "]";
        }
    }

    public String encrypt(String token, String... context) {
        String kid = secrets.activeKid();
        if (kid == null) throw new IllegalStateException(ACTIVE + " is not set");
        byte[] iv = new byte[IV_BYTES];
        random.nextBytes(iv);
        try {
            byte[] sealed = cipher(Cipher.ENCRYPT_MODE, kid, iv, context).doFinal(token.getBytes(StandardCharsets.UTF_8));
            byte[] out = Arrays.copyOf(iv, iv.length + sealed.length);
            System.arraycopy(sealed, 0, out, iv.length, sealed.length);
            return VERSION + "." + kid + "." + B64.encodeToString(out);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Null when the value does not decrypt: no active key, an unknown key, another context, altered or malformed. */
    public Decrypted decrypt(String value, String... context) {
        String[] parts = value.split("\\.", -1);
        if (!configured() || parts.length != 3 || !VERSION.equals(parts[0]) || secrets.resolve(parts[1]) == null) return null;
        String kid = parts[1];
        try {
            byte[] in = B64D.decode(parts[2]);
            if (in.length < IV_BYTES + TAG_BITS / 8) return null;
            byte[] plain = cipher(Cipher.DECRYPT_MODE, kid, Arrays.copyOf(in, IV_BYTES), context)
                .doFinal(in, IV_BYTES, in.length - IV_BYTES);
            return new Decrypted(new String(plain, StandardCharsets.UTF_8), !kid.equals(secrets.activeKid()));
        } catch (IllegalArgumentException | GeneralSecurityException e) {
            return null;
        }
    }

    private Cipher cipher(int mode, String kid, byte[] iv, String[] context) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance(TRANSFORMATION);
        cipher.init(mode, new SecretKeySpec(hkdf(secrets.resolve(kid), HKDF_INFO.getBytes(StandardCharsets.UTF_8)), "AES"),
            new GCMParameterSpec(TAG_BITS, iv));
        // NUL cannot occur in the parts, so different contexts never give the same bytes.
        cipher.updateAAD((VERSION + "\0" + kid + "\0" + String.join("\0", context)).getBytes(StandardCharsets.UTF_8));
        return cipher;
    }

    /** HKDF-SHA256 (RFC 5869) without salt, for one block of output (32 bytes). */
    static byte[] hkdf(byte[] secret, byte[] info) throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(new byte[32], "HmacSHA256"));
        byte[] prk = mac.doFinal(secret);
        mac.init(new SecretKeySpec(prk, "HmacSHA256"));
        mac.update(info);
        mac.update((byte) 1);
        return mac.doFinal();
    }
}
