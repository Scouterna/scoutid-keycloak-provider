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

    private static DeviceCookieData data() {
        DeviceCookieData d = new DeviceCookieData();
        d.add("signed-in-old", "s1");
        d.add("signed-out", null);
        d.add("just-logged-in", "s2");
        d.bind("first-client", "signed-in-old");
        d.bind("second-client", "just-logged-in");
        return d;
    }

    private static int size(DeviceCookieData d) {
        return DeviceCookieCodec.encode(d, "scoutid", "kid", KEY).length();
    }

    private static List<String> fit(DeviceCookieData d, int max) {
        List<DeviceCookieData.Account> dropped = new ArrayList<>();
        DeviceCookieStore.fit(d, "scoutid", "kid", KEY, max, dropped);
        return dropped.stream().map(DeviceCookieData.Account::userId).toList();
    }

    @Test
    void aTooLargeCookieGivesUpBindingsThenSignedOutThenOldestAccounts() {
        DeviceCookieData d = data();
        assertEquals(List.of(), fit(d, size(d)), "a cookie that fits is left alone");
        assertEquals(2, d.bindings().size());

        assertEquals(List.of(), fit(d, size(d) - 1));
        assertEquals(List.of("second-client"), List.copyOf(d.bindings().keySet()), "the oldest binding goes first");

        assertEquals(List.of("signed-out", "signed-in-old"), fit(d, 1));
        assertEquals(List.of("just-logged-in"), d.accounts().stream().map(DeviceCookieData.Account::userId).toList(),
            "never the newest");
        assertTrue(d.bindings().isEmpty());

        DeviceCookieData full = new DeviceCookieData();
        for (int i = 0; i < 60; i++) full.add("user-" + UUID.randomUUID(), UUID.randomUUID().toString());
        fit(full, DeviceCookieStore.MAX_ENCODED);
        assertTrue(size(full) <= DeviceCookieStore.MAX_ENCODED, "the real limit is kept");

        DeviceCookieData ended = data();
        ended.endSessionsUnless("s2"::equals);
        DeviceCookieData read = DeviceCookieCodec.decode(DeviceCookieCodec.encode(ended, "scoutid", "kid", KEY), "scoutid", kid -> KEY);
        assertEquals(ended.accounts(), read.accounts(), "ended sessions survive the round trip");
        assertEquals(List.of("s1"), read.account("signed-in-old").endedSessionIds());
    }

    @Test
    void theAccountListAndItsBindings() {
        DeviceCookieData d = new DeviceCookieData();
        d.add("a", "s1");
        d.add("b", "s2");
        d.add("a", "s3");
        assertEquals(List.of("b", "a"), d.accounts().stream().map(DeviceCookieData.Account::userId).toList(), "newest last");
        assertEquals(List.of("s1", "s3"), d.account("a").sessionIds());

        d.retainSessions("a", Set.of("s3"));
        assertEquals(List.of("s3"), d.account("a").sessionIds());
        d.retainSessions("a", Set.of());
        assertTrue(d.account("a").expired(), "expired, but still listed");

        d.bind("c1", "a");
        d.bind("c2", "b");
        d.remove("a");
        assertNull(d.account("a"));
        assertEquals(Map.of("c2", "b"), d.bindings());

        for (int i = 0; i < 30; i++) d.bind("client-" + i, "b");
        d.bind("client-0", "b");
        d.capBindings(DeviceCookieStore.MAX_BINDINGS);
        assertEquals(DeviceCookieStore.MAX_BINDINGS, d.bindings().size());
        assertTrue(d.bindings().containsKey("client-0"), "rebinding made it the newest");
        assertFalse(d.bindings().containsKey("client-1"));
    }
}
