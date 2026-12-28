package se.scouterna.keycloak.chooser;

import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class DeviceCookieKeysTest {

    private static final String SECRET = "a-secret-of-at-least-32-characters!!";

    @Test
    void notConfiguredWithoutASecret() {
        assertFalse(new DeviceCookieKeys(Map.of()).configured());
        assertNull(new DeviceCookieKeys(Map.of()).activeKey());
    }

    @Test
    void aShortSecretIsRefused() {
        assertThrows(IllegalStateException.class,
            () -> new DeviceCookieKeys(Map.of(DeviceCookieKeys.ACTIVE, "too-short")));
    }

    @Test
    void keyIdIsDerivedFromTheSecretAndStable() {
        DeviceCookieKeys a = new DeviceCookieKeys(Map.of(DeviceCookieKeys.ACTIVE, SECRET));
        DeviceCookieKeys b = new DeviceCookieKeys(Map.of(DeviceCookieKeys.ACTIVE, SECRET + "\n"));
        assertTrue(a.configured());
        assertEquals(8, a.activeKid().length());
        assertEquals(a.activeKid(), b.activeKid(), "surrounding whitespace (a secret file's newline) does not matter");
        assertNotNull(a.resolve(a.activeKid()));
        assertNull(a.resolve("nope"));
    }

    @Test
    void thePreviousSecretVerifiesButDoesNotSign() {
        DeviceCookieKeys k = new DeviceCookieKeys(Map.of(DeviceCookieKeys.PREVIOUS, SECRET));
        assertFalse(k.configured(), "a previous secret alone cannot sign");
    }
}
