package se.scouterna.keycloak.chooser;

import org.jboss.logging.Logger;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.services.managers.AuthenticationManager;
import se.scouterna.keycloak.person.Link;
import se.scouterna.keycloak.person.LinkPolicy;
import se.scouterna.keycloak.person.PersonUsers;

import java.util.ArrayList;
import java.util.List;

/**
 * The accounts a browser can use right now: the live member sessions in the device cookie, plus the links of
 * the live person sessions that have no session yet. This is where the session lifetime rule is enforced
 * on use: a linked session whose person session is gone, or whose link was removed, is ended and dropped.
 */
final class AccountList {

    private static final Logger log = Logger.getLogger(AccountList.class);

    /**
     * One card. {@code userSession} is null for a link that is not opened yet ("slot", id "link:...").
     * {@code person} is set for linked sessions and slots.
     */
    record Entry(String id, AuthMethod method, UserModel user, UserSessionModel userSession, PersonSession person,
                 AccountEligibility.Result eligible) {
        String key() {
            return AccountChooserAuthenticator.accountKey(id);
        }
    }

    final List<Entry> entries = new ArrayList<>();
    final List<PersonSession> persons = new ArrayList<>();
    /** True if dead entries were removed from the cookie data, which the caller must write. */
    boolean changed;

    static AccountList build(KeycloakSession session, RealmModel realm, DeviceCookieData data, ChooserMode mode, AccountEligibility eligibility) {
        AccountList list = new AccountList();
        List<DeviceCookieData.Account> members = new ArrayList<>();
        for (DeviceCookieData.Account a : new ArrayList<>(data.accounts())) {
            UserSessionModel us = session.sessions().getUserSession(realm, a.sessionId());
            if (!isLive(realm, us)) {
                data.removeAccount(a.sessionId());
                list.changed = true;
            } else if (a.method() == AuthMethod.PERSON) {
                list.persons.add(PersonSession.of(us));
            } else {
                members.add(a);
            }
        }
        endPasswordPersonsWithoutTheirLogin(session, realm, data, list, members);
        for (DeviceCookieData.Account a : members) {
            UserSessionModel us = session.sessions().getUserSession(realm, a.sessionId());
            PersonSession person = null;
            if (a.method() != AuthMethod.PASSWORD) {
                person = list.personOf(us.getNote(SessionNotes.PERSON_SESSION));
                if (person == null || !linkStillHolds(person, us, a.method())) {
                    log.debugf("Ending linked session %s: its person session or link is gone", us.getId());
                    AuthenticationManager.backchannelLogout(session, us, false);
                    data.removeAccount(a.sessionId());
                    list.changed = true;
                    continue;
                }
            }
            list.entries.add(new Entry(a.sessionId(), a.method(), us.getUser(), us, person, eligibility.check(mode, a.method())));
        }
        for (PersonSession p : list.persons) {
            for (Link link : PersonUsers.links(p.user())) {
                UserModel member = PersonUsers.member(session, realm, link.memberNo());
                AuthMethod method = methodOf(link);
                if (member != null && member.isEnabled() && LinkPolicy.mayUseLink(p.assurance(), link.type()) && !list.covers(p, member)) {
                    list.entries.add(new Entry("link:" + p.session().getId() + ":" + link.memberNo(), method, member, null, p,
                        eligibility.check(mode, method)));
                }
            }
        }
        return list;
    }

    /**
     * A person session that rests on a Scoutnet password login (D31) is that login: once the password session of the
     * person's own account is gone, the person session goes too (and with it every linked session).
     */
    private static void endPasswordPersonsWithoutTheirLogin(KeycloakSession session, RealmModel realm, DeviceCookieData data,
                                                            AccountList list, List<DeviceCookieData.Account> members) {
        for (PersonSession p : List.copyOf(list.persons)) {
            if (p.assurance() != LinkPolicy.Assurance.SCOUTNET_PASSWORD) continue;
            Link self = PersonUsers.selfLink(p.user());
            boolean loggedIn = self != null && members.stream().anyMatch(a -> a.method() == AuthMethod.PASSWORD
                && self.memberNo().equals(PersonUsers.memberNo(session.sessions().getUserSession(realm, a.sessionId()).getUser())));
            if (!loggedIn) {
                AuthenticationManager.backchannelLogout(session, p.session(), false);
                data.removeAccount(p.session().getId());
                list.persons.remove(p);
                list.changed = true;
            }
        }
    }

    static AuthMethod methodOf(Link link) {
        return link.type() == Link.Type.SELF ? AuthMethod.BANKID_SELF : AuthMethod.BANKID_GUARDIAN;
    }

    private static boolean isLive(RealmModel realm, UserSessionModel us) {
        return us != null && us.getUser() != null && us.getUser().isEnabled() && AuthenticationManager.isSessionValid(realm, us);
    }

    private static boolean linkStillHolds(PersonSession person, UserSessionModel linked, AuthMethod method) {
        Link link = PersonUsers.link(person.user(), PersonUsers.memberNo(linked.getUser()));
        return link != null && methodOf(link) == method;
    }

    private PersonSession personOf(String personSessionId) {
        return persons.stream().filter(p -> p.session().getId().equals(personSessionId)).findFirst().orElse(null);
    }

    /** A link needs no card of its own if its member already has a session that came from this person or is the member's own login. */
    private boolean covers(PersonSession person, UserModel member) {
        return entries.stream().anyMatch(e -> e.user().getId().equals(member.getId())
            && (e.method() == AuthMethod.PASSWORD || (e.person() != null && e.person().user().getId().equals(person.user().getId()))));
    }

    Entry byKey(String key) {
        return key == null ? null : entries.stream().filter(e -> e.key().equals(key)).findFirst().orElse(null);
    }

    Entry byId(String id) {
        return entries.stream().filter(e -> e.id().equals(id)).findFirst().orElse(null);
    }

    /** The person who may add a child here: the first live person session whose assurance allows it. */
    PersonSession guardianCreator() {
        return persons.stream().filter(p -> LinkPolicy.mayCreateGuardianLink(p.assurance())).findFirst().orElse(null);
    }

    /** The person with this user id, if their assurance may create guardian links (the linked accounts pages). */
    PersonSession guardianCreator(String userId) {
        return persons.stream().filter(p -> p.user().getId().equals(userId) && LinkPolicy.mayCreateGuardianLink(p.assurance())).findFirst().orElse(null);
    }
}
