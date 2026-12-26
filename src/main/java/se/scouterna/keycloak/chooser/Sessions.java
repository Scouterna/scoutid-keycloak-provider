package se.scouterna.keycloak.chooser;

import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.models.utils.KeycloakModelUtils;
import org.keycloak.services.managers.AuthenticationManager;
import org.keycloak.sessions.AuthenticationSessionModel;
import se.scouterna.keycloak.person.Link;
import se.scouterna.keycloak.person.PersonUsers;

/**
 * The rules that tie a linked session to its person: "a linked session never outlives its person session, and
 * never outlives the link it was opened through". {@link #holds} is the one check; it runs when the chooser lists
 * the accounts and on every token a linked session is asked for ({@code ScoutidDelegationMapper}, which makes
 * refresh fail). {@link #endLinked} ends the sessions at once when a link is removed.
 */
public final class Sessions {

    private Sessions() {}

    /** The session with this id if it exists and is still valid, else null. */
    public static UserSessionModel live(KeycloakSession session, RealmModel realm, String sessionId) {
        UserSessionModel us = sessionId == null ? null : session.sessions().getUserSession(realm, sessionId);
        return us != null && us.getUser() != null && us.getUser().isEnabled() && AuthenticationManager.isSessionValid(realm, us) ? us : null;
    }

    /** The live session of this user that the device cookie lists with this method, or null. */
    static UserSessionModel liveOf(KeycloakSession session, RealmModel realm, DeviceCookieData data, UserModel user, AuthMethod method) {
        for (DeviceCookieData.Account a : data.accounts()) {
            UserSessionModel us = a.method() == method ? live(session, realm, a.sessionId()) : null;
            if (us != null && us.getUser().getId().equals(user.getId())) return us;
        }
        return null;
    }

    /** A new user session of this user with its method noted. Every ScoutID session gets its own random id. */
    static UserSessionModel create(KeycloakSession kc, RealmModel realm, UserModel user, AuthenticationSessionModel authSession,
                                   boolean rememberMe, AuthMethod method) {
        UserSessionModel us = kc.sessions().createUserSession(KeycloakModelUtils.generateId(), realm, user, user.getUsername(),
            kc.getContext().getConnection().getRemoteHost(), authSession.getProtocol(), rememberMe, null, null,
            UserSessionModel.SessionPersistenceState.fromString(authSession.getClientNote(AuthenticationManager.USER_SESSION_PERSISTENT_STATE)));
        us.setNote(SessionNotes.AUTH_METHOD, method.id());
        return us;
    }

    public static AuthMethod methodOf(Link link) {
        return link.type() == Link.Type.SELF ? AuthMethod.LINK_SELF : AuthMethod.LINK_GUARDIAN;
    }

    /**
     * @param person the live person session the linked session names, or null if there is none
     * @return true if the linked session may go on: that person session is alive and the person still has the link
     *         it was opened through (same member, same type).
     */
    public static boolean holds(UserSessionModel person, UserSessionModel linked) {
        AuthMethod method = AuthMethod.fromId(linked.getNote(SessionNotes.AUTH_METHOD));
        if (person == null || method == null || !method.isLinked()
            || !AuthMethod.PERSON.id().equals(person.getNote(SessionNotes.AUTH_METHOD))
            || !person.getUser().getId().equals(linked.getNote(SessionNotes.DELEGATED_BY))) {
            return false;
        }
        Link link = PersonUsers.link(person.getUser(), PersonUsers.memberNo(linked.getUser()));
        return link != null && methodOf(link) == method;
    }

    /** Ends, now, the sessions this person opened for the member (a link was removed or changed). */
    public static void endLinked(KeycloakSession session, RealmModel realm, UserModel person, String memberNo) {
        UserModel member = PersonUsers.member(session, realm, memberNo);
        if (member == null) return;
        session.sessions().getUserSessionsStream(realm, member)
            .filter(us -> person.getId().equals(us.getNote(SessionNotes.DELEGATED_BY)))
            .toList()
            .forEach(us -> end(session, us));
    }

    static void end(KeycloakSession session, UserSessionModel us) {
        AuthenticationManager.backchannelLogout(session, us, false);
    }
}
