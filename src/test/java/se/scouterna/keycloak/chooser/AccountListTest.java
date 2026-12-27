package se.scouterna.keycloak.chooser;

import org.junit.jupiter.api.Test;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserSessionModel;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class AccountListTest {

    private final UserModel a = Models.member("user-a", "9100001");
    private final UserModel b = Models.member("user-b", "9100002");
    private final UserModel disabled = Models.user("user-c", "9100003@scoutnet", false, Map.of());
    private final Map<String, UserModel> users = new HashMap<>();
    private final Map<String, UserSessionModel> sessions = new HashMap<>();

    private AccountList.Env env() {
        users.putAll(Map.of("user-a", a, "user-b", b, "user-c", disabled));
        return new AccountList.Env(users::get, sessions::get);
    }

    @Test
    void liveAccountsKeepTheirSessions() {
        sessions.put("sa", Models.session("sa", a));
        DeviceCookieData d = new DeviceCookieData();
        d.add("user-a", "sa");
        AccountList list = AccountList.build(env(), d);
        assertEquals(1, list.entries.size());
        assertTrue(list.entries.get(0).live());
        assertFalse(list.changed);
    }

    @Test
    void aLoginThatWasNeverCompletedDoesNotMakeTheAccountLive() {
        sessions.put("sa", Models.unfinished("sa", a));
        DeviceCookieData d = new DeviceCookieData();
        d.add("user-a", "sa");
        AccountList list = AccountList.build(env(), d);
        assertFalse(list.entries.get(0).live());
        assertEquals(List.of("sa"), d.account("user-a").sessionIds(), "kept: the login may still be completed");
        assertFalse(list.changed);
    }

    @Test
    void sessionsOfAnEarlierBrowserRunAreNeverUsedButKeptWhileAlive() {
        sessions.put("old", Models.session("old", a));
        DeviceCookieData d = new DeviceCookieData();
        d.add("user-a", "old");
        d.add("user-a", "gone");
        d.endSessionsUnless(id -> false);
        AccountList list = AccountList.build(env(), d);
        assertFalse(list.entries.get(0).live());
        assertEquals(List.of("old"), d.account("user-a").endedSessionIds());
        assertEquals(List.of("old"), d.account("user-a").allSessionIds());
        assertTrue(list.changed);
    }

    @Test
    void anAccountWhoseSessionEndedBecomesExpiredAndKeepsItsName() {
        DeviceCookieData d = new DeviceCookieData();
        d.add("user-a", "gone");
        AccountList list = AccountList.build(env(), d);
        assertFalse(list.entries.get(0).live());
        assertEquals("Fia Fixtur", AccountList.displayName(list.entries.get(0).user()));
        assertTrue(list.changed, "the cookie must be rewritten without the dead session id");
        assertTrue(d.account("user-a").expired());
    }

    @Test
    void anAccountWithSeveralSessionsKeepsTheLiveOnesAndAttachesTheNewest() {
        sessions.put("s1", Models.session("s1", a));
        sessions.put("s3", Models.session("s3", a));
        DeviceCookieData d = new DeviceCookieData();
        d.add("user-a", "s1");
        d.add("user-a", "s2");
        d.add("user-a", "s3");
        AccountList list = AccountList.build(env(), d);
        assertEquals(2, list.entries.get(0).sessions().size());
        assertEquals("s3", list.entries.get(0).userSession().getId());
        assertTrue(list.changed);
        assertEquals(List.of("s1", "s3"), d.account("user-a").sessionIds());
    }

    @Test
    void anExpiredAccountStaysExpiredWithoutRewritingTheCookie() {
        DeviceCookieData d = new DeviceCookieData();
        d.add("user-a", null);
        AccountList list = AccountList.build(env(), d);
        assertEquals(1, list.entries.size());
        assertFalse(list.changed);
    }

    @Test
    void unknownAndDisabledUsersAreDroppedWithTheirBindings() {
        sessions.put("sc", Models.session("sc", disabled));
        DeviceCookieData d = new DeviceCookieData();
        d.add("user-c", "sc");
        d.add("nobody", null);
        d.bind("client", "user-c");
        AccountList list = AccountList.build(env(), d);
        assertTrue(list.entries.isEmpty());
        assertTrue(list.changed);
        assertTrue(d.accounts().isEmpty());
        assertTrue(d.bindings().isEmpty());
    }

    @Test
    void aSessionOfAnotherUserIsNeverAttachedToAnAccount() {
        sessions.put("sb", Models.session("sb", b));
        DeviceCookieData d = new DeviceCookieData();
        d.add("user-a", "sb");
        AccountList list = AccountList.build(env(), d);
        assertFalse(list.entries.get(0).live());
    }

    @Test
    void entriesKeepTheCookieOrderAndAreFoundByKeyAndUser() {
        sessions.put("sa", Models.session("sa", a));
        DeviceCookieData d = new DeviceCookieData();
        d.add("user-b", null);
        d.add("user-a", "sa");
        AccountList list = AccountList.build(env(), d);
        assertEquals(List.of("user-b", "user-a"), list.entries.stream().map(AccountList.Entry::id).toList());
        assertSame(list.entries.get(1), byKey(list, "user-a"));
        assertSame(list.entries.get(0), list.byUserId("user-b"));
        assertNull(byKey(list, "forged"));
        assertNull(byKey(list, null));
    }

    @Test
    void theHintedAccountComesFirst() {
        DeviceCookieData d = new DeviceCookieData();
        d.add("user-a", null);
        d.add("user-b", null);
        AccountList list = AccountList.build(env(), d);
        list.hintedFirst(null);
        assertEquals(List.of("user-a", "user-b"), list.entries.stream().map(AccountList.Entry::id).toList());
        list.hintedFirst("9100002");
        assertEquals(List.of("user-b", "user-a"), list.entries.stream().map(AccountList.Entry::id).toList());
    }

    @Test
    void theKeyOfACardIsTheUserIdAndOnlyMeansSomethingAgainstTheCookie() {
        sessions.put("sa", Models.session("sa", a));
        DeviceCookieData d = new DeviceCookieData();
        d.add("user-a", "sa");
        AccountList list = AccountList.build(env(), d);
        assertEquals("user-a", list.entries.get(0).key());
        assertNull(byKey(list, "user-b"), "a user id that is not on the device is not an account");
    }

    @Test
    void loginHintMatchesMemberNumberAndUsernameButNotTheEmail() {
        assertTrue(AccountList.matchesHint(a, "9100001"));
        assertTrue(AccountList.matchesHint(a, " 9100001@scoutnet "));
        assertFalse(AccountList.matchesHint(a, "fia.9100001@example.test"), "an email address is shared and mutable");
        assertFalse(AccountList.matchesHint(a, "9100002"));
        assertFalse(AccountList.matchesHint(a, ""));
        assertFalse(AccountList.matchesHint(a, null));
    }

    @Test
    void loginNameIsTheMemberNumberAndDisplayNameFallsBackToTheUsername() {
        assertEquals("9100001", AccountList.loginName(a));
        UserModel bare = Models.user("u", "9100009@scoutnet", true, Map.of());
        assertEquals("9100009@scoutnet", AccountList.loginName(bare));
        assertEquals("9100009@scoutnet", AccountList.displayName(bare));
    }

    private static AccountList.Entry byKey(AccountList list, String key) {
        return list.entries.stream().filter(e -> e.key().equals(key)).findFirst().orElse(null);
    }
}
