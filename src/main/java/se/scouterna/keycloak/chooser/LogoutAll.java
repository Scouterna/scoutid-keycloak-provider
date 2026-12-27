package se.scouterna.keycloak.chooser;

import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.services.managers.AuthenticationManager;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.stream.Collectors;

/**
 * "Logga ut från alla konton": ends every session of the browser's accounts and forgets the accounts. Offered on the logout
 * confirmation page, outside any login flow, so it carries its own CSRF token: its expiry time and a MAC, with the device
 * cookie key, over that time, the accounts listed in the request's device cookie and the browser-session cookie. Another site
 * cannot read the page, and has no token for this browser.
 */
public final class LogoutAll {

    /** How long the logout page's button works. */
    static final Duration TOKEN_LIFETIME = Duration.ofMinutes(10);

    private final KeycloakSession session;
    private final RealmModel realm;
    private final DeviceCookieKeys keys;
    private final DeviceCookieStore store;

    public LogoutAll(KeycloakSession session, DeviceCookieKeys keys) {
        this.session = session;
        this.realm = session.getContext().getRealm();
        this.keys = keys;
        this.store = new DeviceCookieStore(session, realm, keys);
    }

    /** The token to post back, or null if this browser has no accounts to sign out. */
    String token() {
        DeviceCookieData data = store.read();
        if (!keys.configured() || data.accounts().isEmpty()) return null;
        return token(keys, realm.getName(), data, store.ensureBrowserValue(), Instant.now().plus(TOKEN_LIFETIME).getEpochSecond());
    }

    static String token(DeviceCookieKeys keys, String realm, DeviceCookieData data, String browserValue, long expires) {
        String accounts = data.accounts().stream().map(DeviceCookieData.Account::userId).sorted().collect(Collectors.joining(","));
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(keys.activeKey(), "HmacSHA256"));
            // "logout-all" keeps it apart from the MAC of the cookie itself
            byte[] input = String.join("\n", "logout-all", realm, DeviceCookieStore.hash(browserValue), Long.toString(expires), accounts)
                .getBytes(StandardCharsets.UTF_8);
            return expires + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(mac.doFinal(input));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Whether {@code posted} is an unexpired token for these accounts in this browser. */
    static boolean valid(DeviceCookieKeys keys, String realm, DeviceCookieData data, String browserValue, String posted, long now) {
        if (posted == null || browserValue == null || !keys.configured() || data.accounts().isEmpty()) return false;
        long expires;
        try {
            expires = Long.parseLong(posted.substring(0, Math.max(0, posted.indexOf('.'))));
        } catch (NumberFormatException e) {
            return false;
        }
        return expires > now && MessageDigest.isEqual(token(keys, realm, data, browserValue, expires).getBytes(StandardCharsets.UTF_8),
            posted.getBytes(StandardCharsets.UTF_8));
    }

    /** @return false, having done nothing, if the token is not a current one for this browser's accounts */
    public boolean run(String posted) {
        if (!valid(keys, realm.getName(), store.read(), store.browserValue(), posted, Instant.now().getEpochSecond())) {
            return false;
        }
        DeviceCookieData data = store.read();
        store.adoptIdentitySession(data);
        for (DeviceCookieData.Account account : data.accounts()) {
            account.allSessionIds().forEach(id -> Sessions.end(session, realm, id));
            data.remove(account.userId());
        }
        store.write(data);
        new AuthenticationManager().expireIdentityCookie(session);
        return true;
    }
}
