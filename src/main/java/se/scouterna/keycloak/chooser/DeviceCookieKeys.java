package se.scouterna.keycloak.chooser;

import se.scouterna.keycloak.EnvSecrets;

import java.util.Map;

/**
 * The secrets that sign the device cookie ({@link EnvSecrets}): {@value #ACTIVE} signs and verifies, {@value #PREVIOUS}
 * only verifies, so a rotation does not drop anybody's accounts from the chooser.
 */
public final class DeviceCookieKeys {

    public static final String ACTIVE = "SCOUTID_DEVICE_COOKIE_SECRET";
    public static final String PREVIOUS = "SCOUTID_DEVICE_COOKIE_SECRET_PREVIOUS";

    private final EnvSecrets secrets;

    DeviceCookieKeys(Map<String, String> env) {
        this.secrets = new EnvSecrets(env, ACTIVE, PREVIOUS, "device cookie");
    }

    public static DeviceCookieKeys fromEnvironment() {
        return new DeviceCookieKeys(System.getenv());
    }

    /** False when no usable active secret is configured: the chooser flows then refuse to run. */
    public boolean configured() {
        return secrets.activeKid() != null;
    }

    public String activeKid() {
        return secrets.activeKid();
    }

    public byte[] activeKey() {
        return configured() ? secrets.resolve(secrets.activeKid()) : null;
    }

    /** The key for this key id, or null. */
    public byte[] resolve(String kid) {
        return secrets.resolve(kid);
    }
}
