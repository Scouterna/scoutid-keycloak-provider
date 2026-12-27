package se.scouterna.keycloak.chooser;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class DeviceCookieDataTest {

    private static final byte[] KEY = "0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.UTF_8);

    @Test
    void addMovesAnExistingUserToTheEnd() {
        DeviceCookieData d = new DeviceCookieData();
        d.add("a", "s1");
        d.add("b", "s2");
        d.add("a", "s3");
        assertEquals(List.of(new DeviceCookieData.Account("b", List.of("s2"), List.of()), new DeviceCookieData.Account("a", List.of("s1", "s3"), List.of())), d.accounts());
    }

    @Test
    void retainingNoSessionExpiresTheAccountButKeepsTheUser() {
        DeviceCookieData d = new DeviceCookieData();
        d.add("a", "s1");
        d.add("a", "s2");
        d.retainSessions("a", Set.of("s2"));
        assertEquals(List.of("s2"), d.account("a").sessionIds());
        d.retainSessions("a", Set.of());
        assertTrue(d.account("a").expired());
    }

    @Test
    void removeAlsoDropsTheBindingsToTheAccount() {
        DeviceCookieData d = new DeviceCookieData();
        d.add("a", "s1");
        d.add("b", "s2");
        d.bind("c1", "a");
        d.bind("c2", "b");
        d.remove("a");
        assertNull(d.account("a"));
        assertEquals(Map.of("c2", "b"), d.bindings());
    }

    @Test
    void reboundWebsiteBecomesTheNewestAndTheOldestBindingsAreCapped() {
        DeviceCookieData d = new DeviceCookieData();
        for (int i = 0; i < 30; i++) d.bind("client-" + i, "u");
        d.bind("client-0", "u");
        d.capBindings(DeviceCookieStore.MAX_BINDINGS);
        assertEquals(DeviceCookieStore.MAX_BINDINGS, d.bindings().size());
        assertTrue(d.bindings().containsKey("client-0"), "rebinding made it the newest");
        assertFalse(d.bindings().containsKey("client-1"));
    }

    private static DeviceCookieData many(int live, int expired) {
        DeviceCookieData d = new DeviceCookieData();
        for (int i = 0; i < expired; i++) d.add("expired-user-" + UUID.randomUUID(), null);
        for (int i = 0; i < live; i++) d.add("live-user-" + UUID.randomUUID(), UUID.randomUUID().toString());
        return d;
    }

    @Test
    void sizeLimitDropsExpiredAccountsBeforeLiveOnes() {
        DeviceCookieData d = many(10, 40);
        List<DeviceCookieData.Account> dropped = new ArrayList<>();
        String value = DeviceCookieStore.fit(d, "scoutid", "k1", KEY, DeviceCookieStore.MAX_ENCODED, dropped);
        assertTrue(value.length() <= DeviceCookieStore.MAX_ENCODED);
        assertFalse(dropped.isEmpty());
        assertTrue(dropped.stream().allMatch(DeviceCookieData.Account::expired), "live accounts are only dropped when no expired one is left");
        assertTrue(d.accounts().stream().filter(a -> !a.expired()).count() == 10);
    }

    @Test
    void sizeLimitDropsTheOldestLiveAccountsLast() {
        DeviceCookieData d = many(60, 0);
        DeviceCookieData.Account oldest = d.accounts().get(0);
        DeviceCookieData.Account newest = d.accounts().get(59);
        List<DeviceCookieData.Account> dropped = new ArrayList<>();
        String value = DeviceCookieStore.fit(d, "scoutid", "k1", KEY, DeviceCookieStore.MAX_ENCODED, dropped);
        assertTrue(value.length() <= DeviceCookieStore.MAX_ENCODED);
        assertEquals(oldest, dropped.get(0));
        assertNotNull(d.account(newest.userId()));
        assertEquals(60, d.accounts().size() + dropped.size());
    }

    @Test
    void aSmallCookieIsLeftAlone() {
        DeviceCookieData d = many(3, 1);
        List<DeviceCookieData.Account> dropped = new ArrayList<>();
        DeviceCookieStore.fit(d, "scoutid", "k1", KEY, DeviceCookieStore.MAX_ENCODED, dropped);
        assertTrue(dropped.isEmpty());
        assertEquals(4, d.accounts().size());
    }
}
