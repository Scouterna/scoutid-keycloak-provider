package se.scouterna.keycloak.chooser;

import org.keycloak.cookie.CookieType;
import org.keycloak.cookie.DefaultCookieProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.sessions.AuthenticationSessionModel;

/**
 * THE workaround that makes concurrent sessions possible.
 *
 * Keycloak's {@code AuthenticationManager.redirectAfterSuccessfulFlow} (static, not overridable)
 * does, after every successful browser login:
 * <pre>
 * if (!compareSessionIdWithSessionCookie(session, userSession.getId())) {
 *     AuthResult result = authenticateIdentityCookie(session, realm, false);
 *     if (result != null &amp;&amp; !result.session().getId().equals(userSession.getId()))
 *         session.sessions().removeUserSession(realm, result.session());   // "Removing old user session"
 * }
 * </pre>
 * i.e. it deletes the user session referenced by the KEYCLOAK_IDENTITY cookie of the request,
 * whatever user it belongs to. That is exactly the one-session-per-browser model and it would
 * kill the previously used account each time another account is added or selected.
 *
 * Both lookups read the request cookies through the CookieProvider, so while the authentication
 * session carries the note {@link #NOTE_KEEP_SESSIONS} we answer "no such cookie" for
 * IDENTITY and SESSION. All other behaviour (writing the new cookies, expiring, logout,
 * every other cookie) is untouched. The note is only set by our own authenticators right
 * before they attach a session.
 *
 * Second job: a guardian session never gets KEYCLOAK_IDENTITY / KEYCLOAK_SESSION ({@link #NOTE_GUARDIAN}). Those
 * cookies mean "single sign-on as this user" to every flow that reads them, including Keycloak's built-in browser
 * flow (the admin console) that cannot be told to refuse a guardian session. The guardian session is reached only
 * through the account chooser and the device cookie, which know what it is.
 */
public class ScoutidCookieProvider extends DefaultCookieProvider {

    public static final String NOTE_KEEP_SESSIONS = "scoutid.keep.other.sessions";
    /** Auth note set by the chooser when it attaches a guardian session: no SSO cookies for this login. */
    public static final String NOTE_GUARDIAN = "scoutid.guardian.login";

    private final KeycloakSession session;

    public ScoutidCookieProvider(KeycloakSession session) {
        super(session);
        this.session = session;
    }

    @Override
    public void set(CookieType cookieType, String value, int maxAge) {
        if ((cookieType == CookieType.IDENTITY || cookieType == CookieType.SESSION) && noteIsTrue(NOTE_GUARDIAN)) return;
        super.set(cookieType, value, maxAge);
    }

    private boolean noteIsTrue(String note) {
        AuthenticationSessionModel as = session.getContext().getAuthenticationSession();
        return as != null && "true".equals(as.getAuthNote(note));
    }

    @Override
    public String get(CookieType cookieType) {
        if (cookieType == CookieType.IDENTITY || cookieType == CookieType.SESSION) {
            if (noteIsTrue(NOTE_KEEP_SESSIONS)) return null;
        }
        return super.get(cookieType);
    }
}
