package se.scouterna.keycloak;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;

/**
 * A secret from the environment (a Kubernetes secret in the chart) and, while it is rotated, the one before it, each
 * known by a key id derived from it, so there is nothing else to configure. Each use has variables of its own, and its
 * key ids are derived with its own label, so they differ even if a secret is reused. A variable that is unset or blank
 * gives no secret; one set to fewer than {@value #MIN_LENGTH} characters is a mistake and is refused, which stops
 * Keycloak from starting.
 */
public final class EnvSecrets {

    public static final int MIN_LENGTH = 32;

    private final String activeKid;
    private final Map<String, byte[]> secrets;

    public EnvSecrets(Map<String, String> env, String activeName, String previousName, String use) {
        String active = secret(env, activeName);
        String previous = secret(env, previousName);
        Map<String, byte[]> known = new HashMap<>();
        if (previous != null) known.put(kid(previous, use), bytes(previous));
        if (active != null) known.put(kid(active, use), bytes(active));
        this.activeKid = active == null ? null : kid(active, use);
        this.secrets = Map.copyOf(known);
    }

    /** The id of the active secret, or null when no usable one is configured. */
    public String activeKid() {
        return activeKid;
    }

    /** The secret with this key id, or null. */
    public byte[] resolve(String kid) {
        return secrets.get(kid);
    }

    private static String secret(Map<String, String> env, String name) {
        String v = env.get(name);
        if (v == null || v.isBlank()) return null;
        if (v.strip().length() < MIN_LENGTH) {
            throw new IllegalStateException(name + " is set but shorter than " + MIN_LENGTH + " characters");
        }
        return v.strip();
    }

    private static byte[] bytes(String secret) {
        return secret.getBytes(StandardCharsets.UTF_8);
    }

    private static String kid(String secret, String use) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(bytes(secret), "HmacSHA256"));
            byte[] h = mac.doFinal((use + " kid").getBytes(StandardCharsets.UTF_8));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(h).substring(0, 8);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }
}
