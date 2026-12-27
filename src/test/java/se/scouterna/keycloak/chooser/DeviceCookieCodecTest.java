package se.scouterna.keycloak.chooser;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class DeviceCookieCodecTest {

    private static final byte[] KEY = "0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.UTF_8);
    private static final DeviceCookieCodec.KeyResolver KEYS = kid -> "k1".equals(kid) ? KEY : null;

    private static DeviceCookieData sample() {
        DeviceCookieData d = new DeviceCookieData();
        d.add("user-A", "sess-A");
        d.add("user-A", "sess-A2");
        d.add("user-B", null);
        d.bind("client-1", "user-A");
        d.bind("client-2", "user-B");
        return d;
    }

    private static String cookie() {
        return DeviceCookieCodec.encode(sample(), "scoutid", "k1", KEY);
    }

    @Test
    void roundTripKeepsAccountsExpiredEntriesAndBindings() {
        DeviceCookieData d = DeviceCookieCodec.decode(cookie(), "scoutid", KEYS);
        assertNotNull(d);
        assertEquals(2, d.accounts().size());
        assertEquals(new DeviceCookieData.Account("user-A", List.of("sess-A", "sess-A2"), List.of()), d.accounts().get(0));
        assertTrue(d.accounts().get(1).expired(), "an expired account keeps only its user id");
        assertEquals(Map.of("client-1", "user-A", "client-2", "user-B"), d.bindings());
    }

    @Test
    void aCookieWithAFieldWeNoLongerKnowStillDecodes() throws Exception {
        // earlier builds wrote "p" (a pinned account)
        DeviceCookieData d = DeviceCookieCodec.decode(signed("{\"v\":1,\"a\":[[\"user-A\",\"sess-A\"]],\"b\":{},\"p\":\"user-A\"}"), "scoutid", KEYS);
        assertEquals(List.of(new DeviceCookieData.Account("user-A", List.of("sess-A"), List.of())), d.accounts());
    }

    /** A cookie with this json, signed with the right key. */
    private static String signed(String json) throws Exception {
        String payload = Base64.getUrlEncoder().withoutPadding().encodeToString(json.getBytes(StandardCharsets.UTF_8));
        javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA256");
        mac.init(new javax.crypto.spec.SecretKeySpec(KEY, "HmacSHA256"));
        return "k1." + payload + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(mac.doFinal(("scoutid.k1." + payload).getBytes(StandardCharsets.UTF_8)));
    }

    @Test
    void theDecodedDataSaysWhichKeyItWasSignedWith() {
        assertEquals("k1", DeviceCookieCodec.decode(cookie(), "scoutid", KEYS).signedWith());
        assertNull(new DeviceCookieData().signedWith(), "data that was not read from a cookie has no key id");
    }

    @Test
    void expiredEntryHoldsNoSessionId() {
        String payload = cookie().split("\\.")[1];
        String json = new String(Base64.getUrlDecoder().decode(payload), StandardCharsets.UTF_8);
        assertTrue(json.contains("[\"user-B\"]") && json.contains("[\"user-A\",\"sess-A\",\"sess-A2\"]"), json);
    }

    @Test
    void tamperedPayloadIsRejected() {
        String[] p = cookie().split("\\.");
        DeviceCookieData forged = sample();
        forged.add("user-C", "sess-C");
        String[] f = DeviceCookieCodec.encode(forged, "scoutid", "k1", KEY).split("\\.");
        assertNull(DeviceCookieCodec.decode(p[0] + "." + f[1] + "." + p[2], "scoutid", KEYS));
    }

    @Test
    void tamperedSignatureIsRejected() {
        String c = cookie();
        String flipped = c.substring(0, c.length() - 1) + (c.endsWith("A") ? "B" : "A");
        assertNull(DeviceCookieCodec.decode(flipped, "scoutid", KEYS));
    }

    @Test
    void wrongKeyIsRejected() {
        byte[] other = "ffffffffffffffffffffffffffffffff".getBytes(StandardCharsets.UTF_8);
        assertNull(DeviceCookieCodec.decode(cookie(), "scoutid", kid -> other));
    }

    @Test
    void cookieIsBoundToItsRealm() {
        assertNull(DeviceCookieCodec.decode(cookie(), "other-realm", KEYS));
    }

    @Test
    void unknownKeyIdIsRejected() {
        assertNull(DeviceCookieCodec.decode(cookie(), "scoutid", kid -> null));
    }

    @Test
    void garbageAndOversizeAreRejected() {
        for (String s : new String[] {null, "", "x", "a.b", "a.b.c", "a.b.c.d", "k1..", "k1.e30.e30"}) {
            assertNull(DeviceCookieCodec.decode(s, "scoutid", KEYS), String.valueOf(s));
        }
        assertNull(DeviceCookieCodec.decode("k1." + "A".repeat(DeviceCookieCodec.MAX_COOKIE_LENGTH) + ".AAAA", "scoutid", KEYS));
    }

    @Test
    void validSignatureOverTheWrongVersionIsRejected() throws Exception {
        // the codec must refuse a format it does not know, however well signed
        assertNull(DeviceCookieCodec.decode(signed("{\"v\":2,\"a\":[],\"b\":{}}"), "scoutid", KEYS));
    }

    @Test
    void keyRotationOldCookiesVerifyWhileThePreviousSecretIsConfigured() {
        String oldSecret = "old-secret-old-secret-old-secret-0123";
        String newSecret = "new-secret-new-secret-new-secret-0123";
        DeviceCookieKeys before = new DeviceCookieKeys(Map.of(DeviceCookieKeys.ACTIVE, oldSecret));
        String c = DeviceCookieCodec.encode(sample(), "scoutid", before.activeKid(), before.activeKey());

        DeviceCookieKeys rotated = new DeviceCookieKeys(Map.of(DeviceCookieKeys.ACTIVE, newSecret, DeviceCookieKeys.PREVIOUS, oldSecret));
        assertNotEquals(before.activeKid(), rotated.activeKid());
        assertNotNull(DeviceCookieCodec.decode(c, "scoutid", rotated::resolve), "signed with the previous key");

        DeviceCookieKeys dropped = new DeviceCookieKeys(Map.of(DeviceCookieKeys.ACTIVE, newSecret));
        assertNull(DeviceCookieCodec.decode(c, "scoutid", dropped::resolve), "previous secret removed");
    }
}
