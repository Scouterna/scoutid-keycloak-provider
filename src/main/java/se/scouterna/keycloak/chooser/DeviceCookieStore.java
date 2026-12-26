package se.scouterna.keycloak.chooser;

import jakarta.ws.rs.core.Cookie;
import jakarta.ws.rs.core.HttpHeaders;
import org.jboss.logging.Logger;
import org.keycloak.crypto.Algorithm;
import org.keycloak.crypto.KeyUse;
import org.keycloak.crypto.KeyWrapper;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserSessionModel;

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
 *
 * Lifetime: a browser-session cookie (no Max-Age), like KEYCLOAK_IDENTITY, unless a session it lists was opened with
 * "remember me"; then Max-Age is that session's maximum lifespan. So the cookie never outlives the sessions it lists,
 * and closing the browser ends SSO unless the user asked otherwise. Dead sessions are pruned on every read.
 *
 * Size: browsers drop cookies over about 4 KB, so the cookie is capped. Beyond {@link #MAX_ENCODED} characters the oldest
 * accounts are ended and dropped, and only the newest {@link #MAX_BINDINGS} website bindings are kept.
 */
public class DeviceCookieStore {

    private static final Logger log = Logger.getLogger(DeviceCookieStore.class);
    public static final String COOKIE_NAME = "SCOUTID_DEVICE";
    static final int MAX_ENCODED = 3500;
    static final int MAX_BINDINGS = 20;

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
        data.capBindings(MAX_BINDINGS);
        String value = "";
        while (!data.isEmpty()) {
            value = DeviceCookieCodec.encode(data, realm.getName(), key.getKid(), key.getSecretKey().getEncoded());
            if (value.length() <= MAX_ENCODED || data.accounts().isEmpty()) break;
            DeviceCookieData.Account oldest = data.accounts().get(0);
            log.warnf("Device cookie too large: ending the oldest account session %s", oldest.sessionId());
            data.removeAccount(oldest.sessionId());
            UserSessionModel us = session.sessions().getUserSession(realm, oldest.sessionId());
            if (us != null) Sessions.end(session, us);
        }
        boolean secure = "https".equalsIgnoreCase(session.getContext().getUri().getBaseUri().getScheme());
        StringBuilder sb = new StringBuilder();
        sb.append(COOKIE_NAME).append('=').append(data.isEmpty() ? "" : value)
          .append("; Path=/realms/").append(realm.getName()).append('/');
        if (data.isEmpty()) sb.append("; Max-Age=0");
        else if (rememberMe(data)) sb.append("; Max-Age=").append(maxLifespanRememberMe());
        sb.append("; HttpOnly; SameSite=Lax");
        if (secure) sb.append("; Secure");
        session.getContext().getHttpResponse().addHeader(HttpHeaders.SET_COOKIE, sb.toString());
    }

    private boolean rememberMe(DeviceCookieData data) {
        return data.accounts().stream().anyMatch(a -> {
            UserSessionModel us = session.sessions().getUserSession(realm, a.sessionId());
            return us != null && us.isRememberMe();
        });
    }

    /** Same rule as Keycloak's KEYCLOAK_IDENTITY for a remember-me session. */
    private int maxLifespanRememberMe() {
        return realm.getSsoSessionMaxLifespanRememberMe() > 0 ? realm.getSsoSessionMaxLifespanRememberMe() : realm.getSsoSessionMaxLifespan();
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
