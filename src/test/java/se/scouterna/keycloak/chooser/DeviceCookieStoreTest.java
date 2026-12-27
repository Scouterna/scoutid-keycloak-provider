package se.scouterna.keycloak.chooser;

import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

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
    void aCookieSignedWithThePreviousKeyIsRewrittenWithTheActiveOne() {
        DeviceCookieKeys before = new DeviceCookieKeys(Map.of(DeviceCookieKeys.ACTIVE, OLD));
        DeviceCookieKeys rotated = new DeviceCookieKeys(Map.of(DeviceCookieKeys.ACTIVE, NEW, DeviceCookieKeys.PREVIOUS, OLD));
        DeviceCookieData data = readWith(before, rotated);
        assertNotNull(data, "the previous secret still verifies");
        assertTrue(new DeviceCookieStore(null, null, rotated).signedWithOldKey(data));
    }

    @Test
    void aCookieSignedWithTheActiveKeyOrNoCookieIsLeftAlone() {
        DeviceCookieKeys keys = new DeviceCookieKeys(Map.of(DeviceCookieKeys.ACTIVE, NEW));
        DeviceCookieStore store = new DeviceCookieStore(null, null, keys);
        assertFalse(store.signedWithOldKey(readWith(keys, keys)));
        assertFalse(store.signedWithOldKey(new DeviceCookieData()));
    }

    @Test
    void afterTheRotationTheOldCookieIsGone() {
        DeviceCookieKeys before = new DeviceCookieKeys(Map.of(DeviceCookieKeys.ACTIVE, OLD));
        DeviceCookieKeys afterRemoval = new DeviceCookieKeys(Map.of(DeviceCookieKeys.ACTIVE, NEW));
        assertNull(readWith(before, afterRemoval));
    }

    @Test
    void theCookieIsSameSiteNoneAndSecureInASecureContextAndLaxOtherwise() {
        assertEquals("SCOUTID_DEVICE=v; Path=/realms/scoutid/; HttpOnly; SameSite=None; Secure",
            DeviceCookieStore.header(DeviceCookieStore.COOKIE_NAME, "v", "scoutid", null, true));
        assertEquals("SCOUTID_DEVICE=v; Path=/realms/scoutid/; HttpOnly; SameSite=Lax",
            DeviceCookieStore.header(DeviceCookieStore.COOKIE_NAME, "v", "scoutid", null, false));
    }

    @Test
    void theAccountListIsKeptForNinetyDaysAfterTheLastWrite() {
        assertTrue(DeviceCookieStore.header("n", "v", "r", DeviceCookieStore.LIFETIME, true).contains("; Max-Age=7776000;"));
        assertTrue(DeviceCookieStore.header("n", "", "r", Duration.ZERO, true).contains("; Max-Age=0;"));
    }

    /** As written by one browser session: one login without remember-me, one with. */
    private static DeviceCookieData written() {
        DeviceCookieData d = new DeviceCookieData();
        d.add("user-a", "plain");
        d.add("user-b", "remembered");
        d.browser(DeviceCookieStore.hash("this-browser-session"));
        DeviceCookieKeys keys = new DeviceCookieKeys(Map.of(DeviceCookieKeys.ACTIVE, NEW));
        String cookie = DeviceCookieCodec.encode(d, "scoutid", keys.activeKid(), keys.activeKey());
        return DeviceCookieCodec.decode(cookie, "scoutid", keys::resolve);
    }

    @Test
    void inTheSameBrowserSessionEveryLoginIsKept() {
        DeviceCookieData data = written();
        DeviceCookieStore.endOfBrowserSession(data, "this-browser-session", "remembered"::equals);
        assertEquals(List.of("plain"), data.account("user-a").sessionIds());
        assertEquals(List.of("remembered"), data.account("user-b").sessionIds());
    }

    @Test
    void afterABrowserRestartTheAccountsStayButOnlyRememberMeLoginsDo() {
        for (String browserValue : new String[] {null, "another-browser-session", written().browser()}) {
            DeviceCookieData data = written();
            DeviceCookieStore.endOfBrowserSession(data, browserValue, "remembered"::equals);
            assertTrue(data.account("user-a").expired(), "signed out, but still listed");
            assertEquals(List.of("plain"), data.account("user-a").endedSessionIds(), "can still be ended");
            assertEquals(List.of("remembered"), data.account("user-b").sessionIds());
        }
    }
}
