package se.scouterna.keycloak.chooser;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;

/**
 * The secrets that sign the device cookie, from the environment (a Kubernetes secret in the chart):
 * {@value #ACTIVE} signs and verifies, {@value #PREVIOUS} only verifies, so a rotation does not drop anybody's accounts
 * from the chooser. The key id is derived from the secret, so there is nothing else to configure. A secret shorter than
 * {@value #MIN_LENGTH} characters is ignored.
 */
public final class DeviceCookieKeys {

    public static final String ACTIVE = "SCOUTID_DEVICE_COOKIE_SECRET";
    public static final String PREVIOUS = "SCOUTID_DEVICE_COOKIE_SECRET_PREVIOUS";
    static final int MIN_LENGTH = 32;

    private final String activeKid;
    private final Map<String, byte[]> keys;

    DeviceCookieKeys(Map<String, String> env) {
        String active = secret(env, ACTIVE);
        String previous = secret(env, PREVIOUS);
        Map<String, byte[]> k = new HashMap<>();
        if (previous != null) k.put(kid(previous), bytes(previous));
        if (active != null) k.put(kid(active), bytes(active));
        this.activeKid = active == null ? null : kid(active);
        this.keys = Map.copyOf(k);
    }

    public static DeviceCookieKeys fromEnvironment() {
        return new DeviceCookieKeys(System.getenv());
    }

    /** False when no usable active secret is configured: the chooser flows then refuse to run. */
    public boolean configured() {
        return activeKid != null;
    }

    public String activeKid() {
        return activeKid;
    }

    public byte[] activeKey() {
        return activeKid == null ? null : keys.get(activeKid);
    }

    /** The key for this key id, or null. */
    public byte[] resolve(String kid) {
        return keys.get(kid);
    }

    private static String secret(Map<String, String> env, String name) {
        String v = env.get(name);
        return v == null || v.strip().length() < MIN_LENGTH ? null : v.strip();
    }

    private static byte[] bytes(String secret) {
        return secret.getBytes(StandardCharsets.UTF_8);
    }

    private static String kid(String secret) {
        try {
            byte[] h = MessageDigest.getInstance("SHA-256").digest(bytes(secret));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(h).substring(0, 8);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
