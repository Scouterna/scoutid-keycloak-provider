package se.scouterna.keycloak.chooser;

import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.models.utils.KeycloakModelUtils;
import org.keycloak.services.managers.AuthenticationManager;
import org.keycloak.sessions.AuthenticationSessionModel;

/** The Keycloak user sessions behind the accounts of a device: one session per account, each with its own random id. */
final class Sessions {

    private Sessions() {}

    /** The session with this id if it exists and is still valid, else null. */
    static UserSessionModel live(KeycloakSession session, RealmModel realm, String sessionId) {
        UserSessionModel us = sessionId == null ? null : session.sessions().getUserSession(realm, sessionId);
        return us != null && us.getUser() != null && us.getUser().isEnabled() && AuthenticationManager.isSessionValid(realm, us) ? us : null;
    }

    /**
     * A new session of this user, with the id of the root authentication session (a random id if a session has it already).
     * It is created here, not by Keycloak, because Keycloak would reuse (or refuse, "different user already authenticated")
     * the session whose id the root authentication session inherited from KEYCLOAK_IDENTITY. The id matters: Keycloak's
     * consent and required action steps, which run in later requests, find the user session by the id of the root
     * authentication session (see ScoutidCookieProvider for how that id stays free).
     */
    static UserSessionModel create(KeycloakSession kc, RealmModel realm, UserModel user, AuthenticationSessionModel authSession, boolean rememberMe) {
        UserSessionModel us = kc.sessions().createUserSession(freeId(kc, realm, authSession), realm, user, user.getUsername(),
            kc.getContext().getConnection().getRemoteAddr(), authSession.getProtocol(), rememberMe, null, null,
            UserSessionModel.SessionPersistenceState.fromString(authSession.getClientNote(AuthenticationManager.USER_SESSION_PERSISTENT_STATE)));
        // Keycloak's attachSession does this too; the consent step refuses a session in any other state.
        us.setState(UserSessionModel.State.LOGGED_IN);
        return us;
    }

    private static String freeId(KeycloakSession kc, RealmModel realm, AuthenticationSessionModel authSession) {
        String rootId = authSession.getParentSession().getId();
        return kc.sessions().getUserSession(realm, rootId) == null ? rootId : KeycloakModelUtils.generateId();
    }

    /** Logs the session out, if it still exists, including back-channel logout to its clients. */
    static void end(KeycloakSession session, RealmModel realm, String sessionId) {
        UserSessionModel us = session.sessions().getUserSession(realm, sessionId);
        if (us != null) AuthenticationManager.backchannelLogout(session, us, false);
    }
}
