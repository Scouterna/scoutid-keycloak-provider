package se.scouterna.keycloak.chooser;

import jakarta.ws.rs.core.Cookie;
import jakarta.ws.rs.core.HttpHeaders;
import org.jboss.logging.Logger;
import org.keycloak.crypto.Algorithm;
import org.keycloak.crypto.KeyUse;
import org.keycloak.crypto.KeyWrapper;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;

import javax.crypto.SecretKey;

/**
 * Reads and writes the signed, HttpOnly, per-realm ScoutID device cookie.
 *
 * Signing key: the realm's active HMAC key (the default "hmac-generated-hs512" provider that
 * every realm has), obtained through the public KeyManager SPI. Cookie contents are signed, not
 * encrypted: they hold only opaque session ids and client ids. Because the MAC key is realm
 * key material, the cookie cannot be forged by the browser, and realm key rotation
 * invalidates old cookies once the old key is removed (the kid selects the key meanwhile).
 *
 * Cookie attributes: Path=/realms/{realm}/ (per realm), HttpOnly, SameSite=Lax (the login
 * request is a top-level navigation), Secure whenever the request came in over https.
 * Max-Age = realm SSO session max lifespan: the cookie has no lifetime of its own, it just must
 * not outlive the longest possible session. Dead sessions are pruned on every read.
 */
public class DeviceCookieStore {

    private static final Logger log = Logger.getLogger(DeviceCookieStore.class);
    public static final String COOKIE_NAME = "SCOUTID_DEVICE";

    private final KeycloakSession session;
    private final RealmModel realm;

    public DeviceCookieStore(KeycloakSession session, RealmModel realm) {
        this.session = session;
        this.realm = realm;
    }

    /** @return never null; an empty data object if the cookie is missing or invalid. */
    public DeviceCookieData read() {
        Cookie c = session.getContext().getRequestHeaders().getCookies().get(COOKIE_NAME);
        if (c == null) return new DeviceCookieData();
        DeviceCookieData data = DeviceCookieCodec.decode(c.getValue(), realm.getName(), this::rawKey);
        if (data == null) {
            log.debugf("Ignoring invalid %s cookie", COOKIE_NAME);
            return new DeviceCookieData();
        }
        return data;
    }

    public void write(DeviceCookieData data) {
        KeyWrapper key = activeKey();
        if (key == null) {
            log.warn("No active HMAC realm key; cannot write device cookie");
            return;
        }
        String value = data.isEmpty() ? "" : DeviceCookieCodec.encode(data, realm.getName(), key.getKid(), key.getSecretKey().getEncoded());
        int maxAge = data.isEmpty() ? 0 : Math.max(realm.getSsoSessionMaxLifespan(), 3600);
        boolean secure = "https".equalsIgnoreCase(session.getContext().getUri().getBaseUri().getScheme());
        String path = "/realms/" + realm.getName() + "/";
        StringBuilder sb = new StringBuilder();
        sb.append(COOKIE_NAME).append('=').append(value)
          .append("; Path=").append(path)
          .append("; Max-Age=").append(maxAge)
          .append("; HttpOnly; SameSite=Lax");
        if (secure) sb.append("; Secure");
        session.getContext().getHttpResponse().addHeader(HttpHeaders.SET_COOKIE, sb.toString());
    }

    private KeyWrapper activeKey() {
        KeyWrapper k = session.keys().getActiveKey(realm, KeyUse.SIG, Algorithm.HS512);
        if (k == null) k = session.keys().getActiveKey(realm, KeyUse.SIG, Algorithm.HS256);
        return k;
    }

    private byte[] rawKey(String kid) {
        for (String alg : new String[] {Algorithm.HS512, Algorithm.HS256}) {
            KeyWrapper k = session.keys().getKey(realm, kid, KeyUse.SIG, alg);
            if (k != null) {
                SecretKey sk = k.getSecretKey();
                if (sk != null) return sk.getEncoded();
            }
        }
        return null;
    }
}
