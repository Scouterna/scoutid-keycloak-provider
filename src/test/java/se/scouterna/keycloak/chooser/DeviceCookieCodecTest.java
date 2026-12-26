package se.scouterna.keycloak.chooser;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class DeviceCookieCodecTest {

    private static final byte[] KEY = "0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.UTF_8);
    private static final DeviceCookieCodec.KeyResolver KEYS = kid -> "k1".equals(kid) ? KEY : null;

    private static DeviceCookieData sample() {
        DeviceCookieData d = new DeviceCookieData();
        d.addAccount("sess-A", AuthMethod.PASSWORD);
        d.addAccount("sess-B", AuthMethod.LINK_GUARDIAN);
        d.bind("client-1", "sess-A");
        d.bind("client-2", "sess-B");
        return d;
    }

    @Test
    void roundTrip() {
        String cookie = DeviceCookieCodec.encode(sample(), "master", "k1", KEY);
        DeviceCookieData d = DeviceCookieCodec.decode(cookie, "master", KEYS);
        assertNotNull(d);
        assertEquals(2, d.accounts().size());
        assertEquals(new DeviceCookieData.Account("sess-B", AuthMethod.LINK_GUARDIAN), d.accounts().get(1));
        assertEquals(Map.of("client-1", "sess-A", "client-2", "sess-B"), d.bindings());
    }

    @Test
    void tamperedPayloadIsRejected() {
        String cookie = DeviceCookieCodec.encode(sample(), "master", "k1", KEY);
        String[] p = cookie.split("\\.");
        // forge: a payload that claims a different method, keeping the old signature
        DeviceCookieData forged = sample();
        forged.addAccount("sess-B", AuthMethod.PASSWORD);
        String forgedCookie = DeviceCookieCodec.encode(forged, "master", "k1", KEY);
        String[] f = forgedCookie.split("\\.");
        assertNull(DeviceCookieCodec.decode(p[0] + "." + f[1] + "." + p[2], "master", KEYS));
    }

    @Test
    void wrongKeyIsRejected() {
        String cookie = DeviceCookieCodec.encode(sample(), "master", "k1", KEY);
        byte[] other = "ffffffffffffffffffffffffffffffff".getBytes(StandardCharsets.UTF_8);
        assertNull(DeviceCookieCodec.decode(cookie, "master", kid -> other));
    }

    @Test
    void cookieIsBoundToRealm() {
        String cookie = DeviceCookieCodec.encode(sample(), "master", "k1", KEY);
        assertNull(DeviceCookieCodec.decode(cookie, "other-realm", KEYS));
    }

    @Test
    void unknownKidIsRejected() {
        String cookie = DeviceCookieCodec.encode(sample(), "master", "rotated-away", KEY);
        assertNull(DeviceCookieCodec.decode(cookie, "master", KEYS));
    }

    @Test
    void garbageIsRejected() {
        assertNull(DeviceCookieCodec.decode(null, "master", KEYS));
        assertNull(DeviceCookieCodec.decode("", "master", KEYS));
        assertNull(DeviceCookieCodec.decode("a.b", "master", KEYS));
        assertNull(DeviceCookieCodec.decode("k1.!!!.???", "master", KEYS));
        assertNull(DeviceCookieCodec.decode("x".repeat(20000), "master", KEYS));
    }

    @Test
    void unknownMethodIsDroppedNotMappedToSomethingElse() {
        DeviceCookieData d = sample();
        String cookie = DeviceCookieCodec.encode(d, "master", "k1", KEY);
        assertEquals(2, DeviceCookieCodec.decode(cookie, "master", KEYS).accounts().size());
        assertNull(AuthMethod.fromId("bankid-guardian"));
        assertEquals(AuthMethod.LINK_SELF, AuthMethod.fromId("link-self"));
    }

    @Test
    void onlyTheNewestBindingsAreKept() {
        DeviceCookieData d = new DeviceCookieData();
        for (int i = 0; i < 5; i++) d.bind("c" + i, "s");
        d.bind("c0", "s"); // a rebound website becomes the newest
        d.capBindings(3);
        assertEquals(java.util.List.of("c3", "c4", "c0"), java.util.List.copyOf(d.bindings().keySet()));
    }

    @Test
    void aFullCookieStaysFarBelowTheBrowserLimit() {
        DeviceCookieData d = new DeviceCookieData();
        for (int i = 0; i < 12; i++) d.addAccount(java.util.UUID.randomUUID().toString(), AuthMethod.LINK_GUARDIAN);
        for (int i = 0; i < DeviceCookieStore.MAX_BINDINGS; i++) d.bind("client-number-" + i, java.util.UUID.randomUUID().toString());
        assertTrue(DeviceCookieCodec.encode(d, "master", "k1", KEY).length() < 4096);
    }

    @Test
    void cookieContainsNoPersonalData() {
        String cookie = DeviceCookieCodec.encode(sample(), "master", "k1", KEY);
        String json = new String(java.util.Base64.getUrlDecoder().decode(cookie.split("\\.")[1]), StandardCharsets.UTF_8);
        assertEquals("{\"v\":1,\"a\":[[\"sess-A\",\"password\"],[\"sess-B\",\"link-guardian\"]],\"b\":{\"client-1\":\"sess-A\",\"client-2\":\"sess-B\"}}", json);
    }
}
