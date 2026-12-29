package se.scouterna.keycloak.chooser;

import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/** The cookie's keys and header. */
class DeviceCookieStoreTest {

    private static final String OLD = "an-old-secret-of-at-least-32-characters!";
    private static final String NEW = "a-new-secret-of-at-least-32-characters!!";

    private static DeviceCookieData readWith(DeviceCookieKeys signer, DeviceCookieKeys reader) {
        DeviceCookieData d = new DeviceCookieData();
        d.add("user-a", "sa");
        String cookie = DeviceCookieCodec.encode(d, "scoutid", signer.activeKid(), signer.activeKey());
        return DeviceCookieCodec.decode(cookie, "scoutid", reader::resolve);
    }

    @Test
    void aRotatedSecretStillVerifiesUntilItIsRemovedButNoLongerSigns() {
        DeviceCookieKeys before = new DeviceCookieKeys(Map.of(DeviceCookieKeys.ACTIVE, OLD));
        DeviceCookieKeys rotated = new DeviceCookieKeys(Map.of(DeviceCookieKeys.ACTIVE, NEW, DeviceCookieKeys.PREVIOUS, OLD));
        DeviceCookieKeys removed = new DeviceCookieKeys(Map.of(DeviceCookieKeys.ACTIVE, NEW));
        assertNotEquals(before.activeKid(), rotated.activeKid(), "signs with the new secret");

        DeviceCookieData old = readWith(before, rotated);
        assertNotNull(old, "the previous secret still verifies");
        DeviceCookieStore store = new DeviceCookieStore(null, null, rotated);
        assertTrue(store.signedWithOldKey(old), "so it is rewritten");
        assertFalse(store.signedWithOldKey(readWith(rotated, rotated)), "signed with the active key");
        assertFalse(store.signedWithOldKey(new DeviceCookieData()), "no cookie");
        assertNull(readWith(before, removed), "previous secret removed");
    }

    @Test
    void theKeysNeedASecretThatIsLongEnough() {
        DeviceCookieKeys none = new DeviceCookieKeys(Map.of());
        assertFalse(none.configured());
        assertNull(none.activeKey());
        assertFalse(new DeviceCookieKeys(Map.of(DeviceCookieKeys.PREVIOUS, OLD)).configured(), "a previous secret alone cannot sign");
        assertThrows(IllegalStateException.class,
            () -> new DeviceCookieKeys(Map.of(DeviceCookieKeys.ACTIVE, "too-short")));

        DeviceCookieKeys a = new DeviceCookieKeys(Map.of(DeviceCookieKeys.ACTIVE, NEW));
        DeviceCookieKeys b = new DeviceCookieKeys(Map.of(DeviceCookieKeys.ACTIVE, NEW + "\n"));
        assertTrue(a.configured());
        assertEquals(a.activeKid(), b.activeKid(), "derived from the secret; a secret file's newline does not matter");
        assertNotNull(a.resolve(a.activeKid()));
        assertNull(a.resolve("nope"));
    }

    @Test
    void theCookieHeader() {
        assertEquals("SCOUTID_DEVICE=v; Path=/realms/scoutid/; HttpOnly; SameSite=None; Secure",
            DeviceCookieStore.header(DeviceCookieStore.COOKIE_NAME, "v", "scoutid", null, true));
        assertEquals("SCOUTID_DEVICE=v; Path=/realms/scoutid/; HttpOnly; SameSite=Lax",
            DeviceCookieStore.header(DeviceCookieStore.COOKIE_NAME, "v", "scoutid", null, false));
        assertTrue(DeviceCookieStore.header("n", "v", "r", DeviceCookieStore.LIFETIME, true).contains("; Max-Age=7776000;"), "90 days");
        assertTrue(DeviceCookieStore.header("n", "", "r", Duration.ZERO, true).contains("; Max-Age=0;"), "removal");
    }
}
