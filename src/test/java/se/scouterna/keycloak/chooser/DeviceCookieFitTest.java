package se.scouterna.keycloak.chooser;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/** What gives way when the cookie gets too large. */
class DeviceCookieFitTest {

    private static final byte[] KEY = "0123456789abcdef0123456789abcdef".getBytes();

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
    void theOldestBindingsGoFirst() {
        DeviceCookieData d = data();
        assertEquals(List.of(), fit(d, size(d) - 1));
        assertEquals(List.of("second-client"), List.copyOf(d.bindings().keySet()));
        assertEquals(3, d.accounts().size());
    }

    @Test
    void thenSignedOutAccountsThenTheOldestAndNeverTheNewest() {
        assertEquals(List.of("signed-out", "signed-in-old"), fit(data(), 1));
        DeviceCookieData d = data();
        fit(d, 1);
        assertEquals(List.of("just-logged-in"), d.accounts().stream().map(DeviceCookieData.Account::userId).toList());
        assertTrue(d.bindings().isEmpty());
    }

    @Test
    void endedSessionsSurviveTheRoundTrip() {
        DeviceCookieData d = data();
        d.endSessionsUnless("s2"::equals);
        DeviceCookieData read = DeviceCookieCodec.decode(DeviceCookieCodec.encode(d, "scoutid", "kid", KEY), "scoutid", kid -> KEY);
        assertEquals(d.accounts(), read.accounts());
        assertEquals(List.of("s1"), read.account("signed-in-old").endedSessionIds());
    }
}
