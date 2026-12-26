package se.scouterna.keycloak.chooser;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserSessionModel;
import se.scouterna.keycloak.person.LinkPolicy.Assurance;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static se.scouterna.keycloak.chooser.SessionNotes.*;

/** The account list is where eligibility, pruning and "linked sessions end with their person or link" are decided. */
class AccountListTest {

    private static final String GUARDIAN_LINK = "guardian|9100005|manual|2026-01-01T00:00:00Z";
    private static final String SELF_LINK = "self|9100001|manual|2026-01-01T00:00:00Z";

    private final Map<String, UserSessionModel> live = new HashMap<>();
    private final Map<String, UserModel> members = new HashMap<>();
    private final List<UserSessionModel> ended = new ArrayList<>();
    private final AccountList.Env env = new AccountList.Env(live::get, members::get, ended::add);

    private final UserModel child = Models.member("c1", "9100005");
    private final UserModel parent = Models.member("m1", "9100001");

    @BeforeEach
    void members() {
        members.put("9100005", child);
        members.put("9100001", parent);
    }

    private UserSessionModel person(String sessionId, UserModel person, Assurance assurance) {
        UserSessionModel us = Models.session(sessionId, person, AUTH_METHOD, "person", ASSURANCE, assurance.id());
        live.put(sessionId, us);
        return us;
    }

    private UserSessionModel linked(String sessionId, UserModel member, AuthMethod method, String personUserId, String personSession) {
        UserSessionModel us = Models.session(sessionId, member, AUTH_METHOD, method.id(), DELEGATED_BY, personUserId, PERSON_SESSION, personSession);
        live.put(sessionId, us);
        return us;
    }

    private static DeviceCookieData cookie(Object... idsAndMethods) {
        DeviceCookieData d = new DeviceCookieData();
        for (int i = 0; i < idsAndMethods.length; i += 2) d.addAccount((String) idsAndMethods[i], (AuthMethod) idsAndMethods[i + 1]);
        return d;
    }

    @Test
    void aLiveGuardianSessionIsACardThatOnlyAnAccountChooserMayUse() {
        UserModel p = Models.person("p1", GUARDIAN_LINK);
        person("ps", p, Assurance.EID);
        linked("ls", child, AuthMethod.LINK_GUARDIAN, "p1", "ps");

        AccountList chooser = AccountList.build(env, cookie("ps", AuthMethod.PERSON, "ls", AuthMethod.LINK_GUARDIAN), ChooserMode.ACCOUNT_CHOOSER);
        assertEquals(1, chooser.entries.size());
        assertTrue(chooser.entries.get(0).eligible());

        AccountList selfOnly = AccountList.build(env, cookie("ps", AuthMethod.PERSON, "ls", AuthMethod.LINK_GUARDIAN), ChooserMode.SELF_ONLY);
        assertFalse(selfOnly.entries.get(0).eligible());
        assertTrue(ended.isEmpty());
    }

    @Test
    void aLinkWithoutSessionIsAnUnopenedSlotAndNeverThePersonItself() {
        person("ps", Models.person("p1", GUARDIAN_LINK), Assurance.EID);

        AccountList list = AccountList.build(env, cookie("ps", AuthMethod.PERSON), ChooserMode.ACCOUNT_CHOOSER);
        assertEquals(1, list.entries.size());
        AccountList.Entry slot = list.entries.get(0);
        assertNull(slot.userSession());
        assertEquals("link:ps:9100005", slot.id());
        assertEquals(AuthMethod.LINK_GUARDIAN, slot.method());
        assertTrue(list.entries.stream().noneMatch(e -> e.method() == AuthMethod.PERSON));
    }

    @Test
    void aSlotForAGuardianLinkIsGreyedOutAtASelfOnlyService() {
        person("ps", Models.person("p1", GUARDIAN_LINK), Assurance.EID);

        AccountList list = AccountList.build(env, cookie("ps", AuthMethod.PERSON), ChooserMode.SELF_ONLY);
        AccountList.Entry slot = list.entries.get(0);
        // A forged post that selects it finds it by key, but it is not eligible, so attach refuses it.
        assertSame(slot, list.byKey(slot.key()));
        assertFalse(slot.eligible());
        assertNull(list.byKey("not-a-key"));
        assertNull(list.byKey(null));
    }

    @Test
    void sessionsThatAreDeadAreDroppedFromTheCookie() {
        DeviceCookieData data = cookie("gone", AuthMethod.PASSWORD);
        AccountList list = AccountList.build(env, data, ChooserMode.SELF_ONLY);
        assertTrue(list.entries.isEmpty());
        assertTrue(data.accounts().isEmpty());
        assertTrue(list.changed);
    }

    @Test
    void aLinkedSessionEndsWhenItsPersonSessionIsGone() {
        UserSessionModel ls = linked("ls", child, AuthMethod.LINK_GUARDIAN, "p1", "ps"); // "ps" is not live
        DeviceCookieData data = cookie("ls", AuthMethod.LINK_GUARDIAN);

        AccountList list = AccountList.build(env, data, ChooserMode.ACCOUNT_CHOOSER);
        assertTrue(list.entries.isEmpty());
        assertEquals(List.of(ls), ended);
        assertTrue(data.accounts().isEmpty());
        assertTrue(list.changed);
    }

    @Test
    void aLinkedSessionEndsWhenTheLinkWasRemoved() {
        UserModel p = Models.person("p1"); // no links any more
        UserSessionModel ps = person("ps", p, Assurance.EID);
        UserSessionModel ls = linked("ls", child, AuthMethod.LINK_GUARDIAN, "p1", "ps");

        AccountList list = AccountList.build(env, cookie("ps", AuthMethod.PERSON, "ls", AuthMethod.LINK_GUARDIAN), ChooserMode.ACCOUNT_CHOOSER);
        assertEquals(List.of(ls), ended);
        assertFalse(ended.contains(ps));
        assertTrue(list.entries.isEmpty());
    }

    @Test
    void aLinkedSessionEndsWhenTheLinkChangedType() {
        person("ps", Models.person("p1", "self|9100005|scoutnet|2026-01-01T00:00:00Z"), Assurance.EID);
        UserSessionModel ls = linked("ls", child, AuthMethod.LINK_GUARDIAN, "p1", "ps");

        AccountList.build(env, cookie("ps", AuthMethod.PERSON, "ls", AuthMethod.LINK_GUARDIAN), ChooserMode.ACCOUNT_CHOOSER);
        assertEquals(List.of(ls), ended);
    }

    @Test
    void aLinkedSessionOfAnotherPersonIsNotTrusted() {
        person("ps", Models.person("p1", GUARDIAN_LINK), Assurance.EID);
        UserSessionModel ls = linked("ls", child, AuthMethod.LINK_GUARDIAN, "someone-else", "ps");

        AccountList.build(env, cookie("ps", AuthMethod.PERSON, "ls", AuthMethod.LINK_GUARDIAN), ChooserMode.ACCOUNT_CHOOSER);
        assertEquals(List.of(ls), ended);
    }

    @Test
    void aPasswordPersonEndsWithItsPasswordLoginAndTakesTheLinkedSessionsWithIt() {
        UserSessionModel ps = person("ps", Models.person("p1", SELF_LINK, GUARDIAN_LINK), Assurance.SCOUTNET_PASSWORD);
        UserSessionModel ls = linked("ls", child, AuthMethod.LINK_GUARDIAN, "p1", "ps");
        DeviceCookieData data = cookie("ps", AuthMethod.PERSON, "ls", AuthMethod.LINK_GUARDIAN); // the password session of 9100001 is gone

        AccountList list = AccountList.build(env, data, ChooserMode.ACCOUNT_CHOOSER);
        assertTrue(ended.containsAll(List.of(ps, ls)));
        assertTrue(list.entries.isEmpty());
        assertTrue(data.accounts().isEmpty());
    }

    @Test
    void aPasswordPersonLivesWhileItsPasswordLoginDoes() {
        person("ps", Models.person("p1", SELF_LINK, GUARDIAN_LINK), Assurance.SCOUTNET_PASSWORD);
        live.put("pw", Models.session("pw", parent, AUTH_METHOD, "password"));

        AccountList list = AccountList.build(env, cookie("ps", AuthMethod.PERSON, "pw", AuthMethod.PASSWORD), ChooserMode.ACCOUNT_CHOOSER);
        assertTrue(ended.isEmpty());
        // the password login of the parent, and the child as a slot (the parent's own link is covered by that login)
        assertEquals(List.of("pw", "link:ps:9100005"), list.entries.stream().map(AccountList.Entry::id).toList());
    }

    @Test
    void onlyAnEidPersonMayAddAChild() {
        person("pe", Models.person("p1"), Assurance.EID);
        person("pp", Models.person("p2"), Assurance.SCOUTNET_PASSWORD);
        live.put("pw", Models.session("pw", Models.member("m2", "9100002"), AUTH_METHOD, "password"));
        AccountList list = AccountList.build(env, cookie("pe", AuthMethod.PERSON, "pp", AuthMethod.PERSON), ChooserMode.ACCOUNT_CHOOSER);

        assertEquals("p1", list.guardianCreator(null).user().getId());
        assertNull(list.guardianCreator("p2"));
    }

    @Test
    void theBadgeSaysWhatIsTrueOfTheSession() {
        UserModel p = Models.person("p1");
        PersonSession eid = new PersonSession(null, p, Assurance.EID);
        PersonSession password = new PersonSession(null, p, Assurance.SCOUTNET_PASSWORD);
        assertEquals("eid", ChooserPage.badge(entry(AuthMethod.LINK_SELF, eid)));
        assertEquals("loggedIn", ChooserPage.badge(entry(AuthMethod.LINK_SELF, password)));
        assertEquals("guardian", ChooserPage.badge(entry(AuthMethod.LINK_GUARDIAN, password)));
        assertEquals("loggedIn", ChooserPage.badge(entry(AuthMethod.PASSWORD, null)));
    }

    private AccountList.Entry entry(AuthMethod method, PersonSession person) {
        return new AccountList.Entry("id", method, child, null, person, true);
    }
}
