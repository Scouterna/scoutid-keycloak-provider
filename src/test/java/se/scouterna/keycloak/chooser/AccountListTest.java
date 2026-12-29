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
    void aLoginThatWasNeverCompletedDoesNotMakeTheAccountLive() {
        sessions.put("sa", Models.unfinished("sa", a));
        DeviceCookieData d = new DeviceCookieData();
        d.add("user-a", "sa");
        AccountList list = AccountList.build(env(), d);
        assertFalse(list.entries.get(0).live());
        assertEquals(List.of("sa"), d.account("user-a").sessionIds(), "kept: the login may still be completed");
    }

    @Test
    void theHintedAccountComesFirst() {
        DeviceCookieData d = new DeviceCookieData();
        d.add("user-a", null);
        d.add("user-b", null);
        AccountList list = AccountList.build(env(), d);
        list.hintedFirst("9100002");
        assertEquals(List.of("user-b", "user-a"), list.entries.stream().map(AccountList.Entry::id).toList());
    }

    @Test
    void onlyKnownEnabledUsersAreListedAndNeverWithSomeoneElsesSession() {
        sessions.put("sb", Models.session("sb", b));
        sessions.put("sc", Models.session("sc", disabled));
        DeviceCookieData d = new DeviceCookieData();
        d.add("user-a", "sb");
        d.add("user-c", "sc");
        d.add("nobody", null);
        d.bind("client", "user-c");
        AccountList list = AccountList.build(env(), d);
        assertEquals(List.of("user-a"), list.entries.stream().map(AccountList.Entry::id).toList());
        assertFalse(list.entries.get(0).live(), "user-b's session is not user-a's");
        assertTrue(list.changed);
        assertNull(d.account("user-c"));
        assertNull(d.account("nobody"));
        assertTrue(d.bindings().isEmpty());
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
        assertEquals("s3", list.entries.get(0).userSession().getId());
        assertEquals(List.of("s1", "s3"), d.account("user-a").sessionIds());
        assertTrue(list.changed, "the cookie must be rewritten without the dead session id");
    }
}
