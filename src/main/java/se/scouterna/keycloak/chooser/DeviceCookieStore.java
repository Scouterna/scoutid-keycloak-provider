package se.scouterna.keycloak.chooser;

import jakarta.ws.rs.core.Cookie;
import jakarta.ws.rs.core.HttpHeaders;
import org.jboss.logging.Logger;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.services.managers.AuthenticationManager;
import org.keycloak.utils.SecureContextResolver;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.function.Predicate;

/**
 * Reads and writes the signed, HttpOnly, per-realm ScoutID device cookie ({@link DeviceCookieCodec}).
 *
 * Attributes: {@code Path=/realms/<realm>/}, HttpOnly, and like Keycloak's own identity cookie {@code SameSite=None; Secure} in a
 * secure context (https, or localhost) and {@code SameSite=Lax} otherwise (a browser drops SameSite=None without Secure).
 * SameSite=None matters: a silent request (prompt=none in an iframe) is cross-site, and without the device cookie the login would
 * see only KEYCLOAK_IDENTITY, the last used account, instead of the account the website is bound to. The cookie holds only
 * opaque ids and is signed; CSRF is covered by Keycloak's {@code session_code} on every login action URL, which the chooser's
 * forms post to, and a forged request cannot do more than a cross-site GET to the authorization endpoint could.
 *
 * Lifetime: the list of accounts is kept for {@link #LIFETIME} after the last write, whatever happens to the sessions and
 * with or without remember-me; only "Ta bort ett konto" and "Logga ut från alla konton" take accounts off it. The logins are
 * not kept that long: like KEYCLOAK_IDENTITY, a session opened without remember-me must not outlive the browser. The device
 * cookie therefore holds the hash of a random value that lives in a second, browser-session cookie ({@link #BROWSER_COOKIE});
 * when the two do not match, the browser has been restarted and only remember-me sessions are still used, so the other
 * accounts show as signed out. Their sessions are remembered as ended ones, so that signing out of all accounts or removing
 * one still ends them.
 *
 * Size: browsers drop cookies over about 4 KB, so it is capped. Only the newest {@link #MAX_BINDINGS} bindings are kept, and
 * beyond {@link #MAX_ENCODED} characters the oldest of those go first. Accounts go last: signed out ones, then the oldest (their
 * sessions are ended), never the newest one.
 */
public final class DeviceCookieStore {

    private static final Logger log = Logger.getLogger(DeviceCookieStore.class);
    public static final String COOKIE_NAME = "SCOUTID_DEVICE";
    static final String BROWSER_COOKIE = "SCOUTID_BROWSER";
    static final Duration LIFETIME = Duration.ofDays(90);
    private static final SecureRandom RANDOM = new SecureRandom();
    static final int MAX_ENCODED = 3500;
    static final int MAX_BINDINGS = 20;

    private final KeycloakSession session;
    private final RealmModel realm;
    private final DeviceCookieKeys keys;

    public DeviceCookieStore(KeycloakSession session, RealmModel realm, DeviceCookieKeys keys) {
        this.session = session;
        this.realm = realm;
        this.keys = keys;
    }

    /**
     * @return never null; empty if the cookie is missing, unsigned, tampered with or signed with an unknown key. The key id the
     *         cookie was signed with is {@link DeviceCookieData#signedWith()}. Sessions of an earlier browser run that were not
     *         remember-me are {@link DeviceCookieData.Account#endedSessionIds()}.
     */
    public DeviceCookieData read() {
        Cookie c = session.getContext().getRequestHeaders().getCookies().get(COOKIE_NAME);
        DeviceCookieData data = c == null ? null : DeviceCookieCodec.decode(c.getValue(), realm.getName(), keys::resolve);
        if (c != null && data == null) log.debugf("Ignoring invalid %s cookie", COOKIE_NAME);
        if (data == null) return new DeviceCookieData();
        endOfBrowserSession(data, browserValue(), this::isRememberMe);
        return data;
    }

    /** Unless the browser still has the value the data was written with, no session that is not remember-me is used again. */
    static void endOfBrowserSession(DeviceCookieData data, String browserValue, Predicate<String> rememberMe) {
        if (browserValue == null || !hash(browserValue).equals(data.browser())) data.endSessionsUnless(rememberMe);
    }

    static String hash(String browserValue) {
        try {
            return Base64.getUrlEncoder().withoutPadding().encodeToString(
                MessageDigest.getInstance("SHA-256").digest(browserValue.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /** The value of the browser-session cookie, or the one set earlier in this request; null if there is neither. */
    String browserValue() {
        Cookie c = session.getContext().getRequestHeaders().getCookies().get(BROWSER_COOKIE);
        return c != null ? c.getValue() : session.getAttribute(BROWSER_COOKIE, String.class);
    }

    /** {@link #browserValue()}, setting the cookie first if the browser has none. */
    String ensureBrowserValue() {
        String value = browserValue();
        if (value != null) return value;
        value = newBrowserValue();
        setCookie(header(BROWSER_COOKIE, value, realm.getName(), null, SecureContextResolver.isSecureContext(session)));
        return value;
    }

    private String newBrowserValue() {
        byte[] bytes = new byte[16];
        RANDOM.nextBytes(bytes);
        String value = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        session.setAttribute(BROWSER_COOKIE, value);
        return value;
    }

    /**
     * True if the cookie was signed with a key other than the active one (the previous secret). It must be rewritten, or the day
     * the previous secret is removed every device that has not logged in since loses its accounts.
     */
    public boolean signedWithOldKey(DeviceCookieData data) {
        return data.signedWith() != null && !data.signedWith().equals(keys.activeKid());
    }

    /**
     * Lists the session of KEYCLOAK_IDENTITY if the device cookie does not know it yet: a user who was logged in before
     * the chooser existed (or through a client with another flow) keeps their login (D19). Keycloak's own cookie vouches
     * for that session, so nothing is trusted that was not already.
     *
     * @return true if the data changed
     */
    public boolean adoptIdentitySession(DeviceCookieData data) {
        AuthenticationManager.AuthResult identity = AuthenticationManager.authenticateIdentityCookie(session, realm, true);
        if (identity == null || identity.user() == null) return false;
        DeviceCookieData.Account known = data.account(identity.user().getId());
        if (known != null && known.sessionIds().contains(identity.session().getId())) return false;
        data.add(identity.user().getId(), identity.session().getId());
        return true;
    }

    public void write(DeviceCookieData data) {
        data.capBindings(MAX_BINDINGS);
        boolean secure = SecureContextResolver.isSecureContext(session);
        String value = "";
        if (!data.isEmpty()) {
            if (!keys.configured()) throw new IllegalStateException("Device cookie secret is not configured");
            String browserValue = browserValue();
            if (browserValue == null) browserValue = newBrowserValue();
            data.browser(hash(browserValue));
            List<DeviceCookieData.Account> dropped = new ArrayList<>();
            value = fit(data, realm.getName(), keys.activeKid(), keys.activeKey(), MAX_ENCODED, dropped);
            for (DeviceCookieData.Account a : dropped) {
                log.warnf("Device cookie too large: dropping an old account (%d sessions)", a.allSessionIds().size());
                endSessions(a);
            }
            setCookie(header(BROWSER_COOKIE, browserValue, realm.getName(), null, secure));
        }
        setCookie(header(COOKIE_NAME, value, realm.getName(), data.isEmpty() ? Duration.ZERO : LIFETIME, secure));
    }

    private void setCookie(String header) {
        session.getContext().getHttpResponse().addHeader(HttpHeaders.SET_COOKIE, header);
    }

    /** The Set-Cookie header. {@code maxAge} null: a browser-session cookie. */
    static String header(String name, String value, String realm, Duration maxAge, boolean secureContext) {
        StringBuilder sb = new StringBuilder(name).append('=').append(value).append("; Path=/realms/").append(realm).append('/');
        if (maxAge != null) sb.append("; Max-Age=").append(maxAge.toSeconds());
        sb.append("; HttpOnly").append(secureContext ? "; SameSite=None; Secure" : "; SameSite=Lax");
        return sb.toString();
    }

    /**
     * Encodes the data, first removing what it takes to fit: bindings, oldest first; then accounts, signed out ones before
     * the others, oldest first. The newest account (the one just logged in) always stays. The removed accounts are added to
     * {@code dropped}.
     */
    static String fit(DeviceCookieData data, String realm, String kid, byte[] key, int max, List<DeviceCookieData.Account> dropped) {
        String value = DeviceCookieCodec.encode(data, realm, kid, key);
        while (value.length() > max) {
            if (!data.bindings().isEmpty()) {
                data.capBindings(data.bindings().size() - 1);
            } else if (data.accounts().size() > 1) {
                List<DeviceCookieData.Account> older = data.accounts().subList(0, data.accounts().size() - 1);
                DeviceCookieData.Account victim = older.stream().filter(DeviceCookieData.Account::expired).findFirst()
                    .orElse(older.get(0));
                data.remove(victim.userId());
                dropped.add(victim);
            } else {
                break;
            }
            value = DeviceCookieCodec.encode(data, realm, kid, key);
        }
        return value;
    }

    private void endSessions(DeviceCookieData.Account account) {
        account.allSessionIds().forEach(id -> Sessions.end(session, realm, id));
    }

    private boolean isRememberMe(String sessionId) {
        UserSessionModel us = session.sessions().getUserSession(realm, sessionId);
        return us != null && us.isRememberMe();
    }
}
