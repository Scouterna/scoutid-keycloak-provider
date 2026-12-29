package se.scouterna.keycloak.chooser;

import org.junit.jupiter.api.Test;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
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

    /** A cookie with this json, signed with the right key. */
    private static String signed(String json) throws GeneralSecurityException {
        Base64.Encoder base64 = Base64.getUrlEncoder().withoutPadding();
        String payload = base64.encodeToString(json.getBytes(StandardCharsets.UTF_8));
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(KEY, "HmacSHA256"));
        return "k1." + payload + "." + base64.encodeToString(mac.doFinal(("scoutid.k1." + payload).getBytes(StandardCharsets.UTF_8)));
    }

    @Test
    void roundTripKeepsAccountsExpiredEntriesAndBindings() throws GeneralSecurityException {
        DeviceCookieData d = DeviceCookieCodec.decode(cookie(), "scoutid", KEYS);
        assertEquals(2, d.accounts().size());
        assertEquals(new DeviceCookieData.Account("user-A", List.of("sess-A", "sess-A2"), List.of()), d.accounts().get(0));
        assertTrue(d.accounts().get(1).expired(), "an expired account keeps only its user id");
        assertEquals(Map.of("client-1", "user-A", "client-2", "user-B"), d.bindings());
        assertEquals("k1", d.signedWith());

        // earlier builds wrote "p" (a pinned account)
        DeviceCookieData old = DeviceCookieCodec.decode(signed("{\"v\":1,\"a\":[[\"user-A\",\"sess-A\"]],\"b\":{},\"p\":\"user-A\"}"), "scoutid", KEYS);
        assertEquals(List.of(new DeviceCookieData.Account("user-A", List.of("sess-A"), List.of())), old.accounts());
    }

    @Test
    void aForgedOrForeignCookieIsRejected() throws GeneralSecurityException {
        String cookie = cookie();
        String[] parts = cookie.split("\\.");
        DeviceCookieData more = sample();
        more.add("user-C", "sess-C");
        String otherPayload = DeviceCookieCodec.encode(more, "scoutid", "k1", KEY).split("\\.")[1];
        byte[] otherKey = "ffffffffffffffffffffffffffffffff".getBytes(StandardCharsets.UTF_8);

        record Row(String what, String cookie, String realm, DeviceCookieCodec.KeyResolver keys) {}
        for (Row row : List.of(
                new Row("tampered payload", parts[0] + "." + otherPayload + "." + parts[2], "scoutid", KEYS),
                new Row("tampered signature", cookie.substring(0, cookie.length() - 1) + (cookie.endsWith("A") ? "B" : "A"), "scoutid", KEYS),
                new Row("wrong key", cookie, "scoutid", kid -> otherKey),
                new Row("another realm", cookie, "other-realm", KEYS),
                new Row("unknown key id", cookie, "scoutid", kid -> null),
                new Row("oversize", "k1." + "A".repeat(DeviceCookieCodec.MAX_COOKIE_LENGTH) + ".AAAA", "scoutid", KEYS),
                new Row("unknown version, well signed", signed("{\"v\":2,\"a\":[],\"b\":{}}"), "scoutid", KEYS))) {
            assertNull(DeviceCookieCodec.decode(row.cookie(), row.realm(), row.keys()), row.what());
        }
        for (String garbage : new String[] {null, "", "x", "a.b", "a.b.c", "a.b.c.d", "k1..", "k1.e30.e30"}) {
            assertNull(DeviceCookieCodec.decode(garbage, "scoutid", KEYS), String.valueOf(garbage));
        }
    }
}
