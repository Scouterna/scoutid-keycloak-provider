package se.scouterna.keycloak.chooser;

import org.jboss.logging.Logger;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserSessionModel;
import se.scouterna.keycloak.person.Link;
import se.scouterna.keycloak.person.LinkPolicy;
import se.scouterna.keycloak.person.PersonUsers;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import java.util.function.Function;

/**
 * The accounts a browser can use right now: the live member sessions in the device cookie, plus the links of
 * the live person sessions that have no session yet. This is where the session lifetime rule is enforced
 * when the chooser runs: a linked session whose person session is gone, or whose link was removed, is ended and dropped
 * (the rest is {@link Sessions}).
 */
final class AccountList {

    private static final Logger log = Logger.getLogger(AccountList.class);

    /** What the list needs from Keycloak. */
    record Env(Function<String, UserSessionModel> liveSession, Function<String, UserModel> member, Consumer<UserSessionModel> end) {
        static Env of(KeycloakSession session, RealmModel realm) {
            return new Env(id -> Sessions.live(session, realm, id), no -> PersonUsers.member(session, realm, no), us -> Sessions.end(session, us));
        }
    }

    /**
     * One card. {@code userSession} is null for a link that is not opened yet ("slot", id "link:...").
     * {@code person} is set for linked sessions and slots.
     */
    record Entry(String id, AuthMethod method, UserModel user, UserSessionModel userSession, PersonSession person, boolean eligible) {
        String key() {
            return ChooserPage.accountKey(id);
        }
    }

    final List<Entry> entries = new ArrayList<>();
    final List<PersonSession> persons = new ArrayList<>();
    /** True if dead entries were removed from the cookie data, which the caller must write. */
    boolean changed;

    static AccountList build(Env env, DeviceCookieData data, ChooserMode mode) {
        AccountList list = new AccountList();
        Map<String, UserSessionModel> members = new HashMap<>();
        for (DeviceCookieData.Account a : List.copyOf(data.accounts())) {
            UserSessionModel us = env.liveSession().apply(a.sessionId());
            if (us == null) list.drop(data, a.sessionId());
            else if (a.method() == AuthMethod.PERSON) list.persons.add(PersonSession.of(us));
            else members.put(a.sessionId(), us);
        }
        list.endPasswordPersonsWithoutTheirLogin(env, data, members);
        for (DeviceCookieData.Account a : List.copyOf(data.accounts())) {
            UserSessionModel us = members.get(a.sessionId());
            if (us == null) continue;
            PersonSession person = null;
            if (a.method() != AuthMethod.PASSWORD) {
                person = list.personOf(us.getNote(SessionNotes.PERSON_SESSION));
                if (person == null || !Sessions.holds(person.session(), us)) {
                    log.debugf("Ending linked session %s: its person session or link is gone", us.getId());
                    env.end().accept(us);
                    list.drop(data, a.sessionId());
                    continue;
                }
            }
            list.entries.add(new Entry(a.sessionId(), a.method(), us.getUser(), us, person, AccountEligibility.check(mode, a.method())));
        }
        for (PersonSession p : list.persons) {
            for (Link link : PersonUsers.links(p.user())) {
                UserModel member = env.member().apply(link.memberNo());
                AuthMethod method = Sessions.methodOf(link);
                if (member != null && member.isEnabled() && !list.covers(p, member)) {
                    list.entries.add(new Entry("link:" + p.session().getId() + ":" + link.memberNo(), method, member, null, p, AccountEligibility.check(mode, method)));
                }
            }
        }
        return list;
    }

    private void drop(DeviceCookieData data, String sessionId) {
        data.removeAccount(sessionId);
        changed = true;
    }

    /**
     * A person session that rests on a Scoutnet password login (D31) is that login: once the password session of the
     * person's own account is gone, the person session goes too (and with it every linked session).
     */
    private void endPasswordPersonsWithoutTheirLogin(Env env, DeviceCookieData data, Map<String, UserSessionModel> members) {
        for (PersonSession p : List.copyOf(persons)) {
            if (p.assurance() != LinkPolicy.Assurance.SCOUTNET_PASSWORD) continue;
            Link self = PersonUsers.selfLink(p.user());
            boolean loggedIn = self != null && data.accounts().stream().anyMatch(a -> a.method() == AuthMethod.PASSWORD
                && members.get(a.sessionId()) != null && self.memberNo().equals(PersonUsers.memberNo(members.get(a.sessionId()).getUser())));
            if (!loggedIn) {
                env.end().accept(p.session());
                drop(data, p.session().getId());
                persons.remove(p);
            }
        }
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

    /** The person who may add a child, optionally a given one: a live person session whose assurance allows it. */
    PersonSession guardianCreator(String userId) {
        return persons.stream().filter(p -> (userId == null || p.user().getId().equals(userId)) && LinkPolicy.mayCreateGuardianLink(p.assurance())).findFirst().orElse(null);
    }
}
