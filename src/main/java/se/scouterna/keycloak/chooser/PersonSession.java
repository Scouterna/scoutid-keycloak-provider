package se.scouterna.keycloak.chooser;

import org.keycloak.common.util.Time;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.sessions.AuthenticationSessionModel;
import se.scouterna.keycloak.person.LinkPolicy.Assurance;

/**
 * The person session (D24): the anchor of a person's linked sessions in this browser. A real Keycloak user
 * session of the person user that no client ever gets attached to, listed in the device cookie as
 * {@link AuthMethod#PERSON}.
 */
public record PersonSession(UserSessionModel session, UserModel user, Assurance assurance) {

    public static PersonSession of(UserSessionModel us) {
        return new PersonSession(us, us.getUser(), Assurance.fromId(us.getNote(SessionNotes.ASSURANCE)));
    }

    /**
     * Opens the person's session, or renews the one already in this browser, and lists it in the cookie data
     * (the caller writes the cookie). A renewed session keeps the stronger assurance.
     */
    public static PersonSession open(KeycloakSession session, RealmModel realm, DeviceCookieData data, UserModel person,
                                     Assurance assurance, AuthenticationSessionModel authSession) {
        UserSessionModel us = Sessions.liveOf(session, realm, data, person, AuthMethod.PERSON);
        if (us != null) {
            if (assurance == Assurance.EID) us.setNote(SessionNotes.ASSURANCE, assurance.id());
            us.setLastSessionRefresh(Time.currentTime());
            return of(us);
        }
        us = Sessions.create(session, realm, person, authSession, false, AuthMethod.PERSON);
        us.setNote(SessionNotes.ASSURANCE, assurance.id());
        data.addAccount(us.getId(), AuthMethod.PERSON);
        return of(us);
    }

    /**
     * Opens a member session through one of this person's links: a new Keycloak user session of the member, with
     * notes that tie it to this person session (see {@link Sessions}) and that feed the token claims.
     */
    public UserSessionModel openLinked(KeycloakSession kc, RealmModel realm, AuthenticationSessionModel authSession,
                                       UserModel member, AuthMethod method) {
        UserSessionModel us = Sessions.create(kc, realm, member, authSession, false, method);
        us.setNote(SessionNotes.DELEGATED_BY, user.getId());
        us.setNote(SessionNotes.PERSON_SESSION, session.getId());
        us.setNote(SessionNotes.ASSURANCE, assurance.id());
        return us;
    }
}
