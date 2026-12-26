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
 */
public class ScoutidCookieProvider extends DefaultCookieProvider {

    public static final String NOTE_KEEP_SESSIONS = "scoutid.keep.other.sessions";

    private final KeycloakSession session;

    public ScoutidCookieProvider(KeycloakSession session) {
        super(session);
        this.session = session;
    }

    @Override
    public String get(CookieType cookieType) {
        if (cookieType == CookieType.IDENTITY || cookieType == CookieType.SESSION) {
            AuthenticationSessionModel as = session.getContext().getAuthenticationSession();
            if (as != null && "true".equals(as.getAuthNote(NOTE_KEEP_SESSIONS))) {
                return null;
            }
        }
        return super.get(cookieType);
    }
}
