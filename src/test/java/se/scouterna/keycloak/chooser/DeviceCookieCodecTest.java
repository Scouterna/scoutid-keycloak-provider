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
        d.addAccount("sess-B", AuthMethod.BANKID_GUARDIAN);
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
        assertEquals(AuthMethod.BANKID_GUARDIAN, d.find("sess-B").method());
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
    void cookieContainsNoPersonalData() {
        String cookie = DeviceCookieCodec.encode(sample(), "master", "k1", KEY);
        String json = new String(java.util.Base64.getUrlDecoder().decode(cookie.split("\\.")[1]), StandardCharsets.UTF_8);
        assertEquals("{\"v\":1,\"a\":[[\"sess-A\",\"password\"],[\"sess-B\",\"bankid-guardian\"]],\"b\":{\"client-1\":\"sess-A\",\"client-2\":\"sess-B\"}}", json);
    }
}
