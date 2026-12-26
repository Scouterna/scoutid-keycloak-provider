package se.scouterna.keycloak.chooser;

import org.junit.jupiter.api.Test;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserSessionModel;

import static org.junit.jupiter.api.Assertions.*;
import static se.scouterna.keycloak.chooser.SessionNotes.*;

/** The rule behind "linked sessions never outlive the person session or the link": checked at the chooser and on every token. */
class SessionsTest {

    private final UserModel child = Models.member("c1", "9100005");
    private final UserSessionModel person = Models.session("ps", Models.person("p1", "guardian|9100005|manual|2026-01-01T00:00:00Z"), AUTH_METHOD, "person");

    private UserSessionModel linked(AuthMethod method, String delegatedBy) {
        return Models.session("ls", child, AUTH_METHOD, method.id(), DELEGATED_BY, delegatedBy, PERSON_SESSION, "ps");
    }

    @Test
    void holdsWhileThePersonSessionLivesAndTheLinkStays() {
        assertTrue(Sessions.holds(person, linked(AuthMethod.LINK_GUARDIAN, "p1")));
    }

    @Test
    void failsWithoutALivePersonSession() {
        assertFalse(Sessions.holds(null, linked(AuthMethod.LINK_GUARDIAN, "p1")));
    }

    @Test
    void failsWhenTheLinkIsOfAnotherTypeNow() {
        assertFalse(Sessions.holds(person, linked(AuthMethod.LINK_SELF, "p1")));
    }

    @Test
    void failsForAPersonThatIsNotTheOneWhoOpenedIt() {
        assertFalse(Sessions.holds(person, linked(AuthMethod.LINK_GUARDIAN, "p2")));
    }

    @Test
    void failsWhenTheNamedPersonSessionIsNotAPersonSession() {
        UserSessionModel notAPerson = Models.session("ps", person.getUser(), AUTH_METHOD, "password");
        assertFalse(Sessions.holds(notAPerson, linked(AuthMethod.LINK_GUARDIAN, "p1")));
    }

    @Test
    void failsWhenTheLinkIsGone() {
        UserSessionModel noLinks = Models.session("ps", Models.person("p1"), AUTH_METHOD, "person");
        assertFalse(Sessions.holds(noLinks, linked(AuthMethod.LINK_GUARDIAN, "p1")));
    }

    @Test
    void aPasswordSessionIsNotALinkedSession() {
        assertFalse(Sessions.holds(person, Models.session("pw", child, AUTH_METHOD, "password")));
    }
}
