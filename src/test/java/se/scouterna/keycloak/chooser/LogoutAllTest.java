package se.scouterna.keycloak.chooser;

import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class LogoutAllTest {

    private final DeviceCookieKeys keys = new DeviceCookieKeys(Map.of(DeviceCookieKeys.ACTIVE, "0123456789abcdef0123456789abcdef"));

    private static DeviceCookieData accounts(String... userIds) {
        DeviceCookieData d = new DeviceCookieData();
        for (String id : userIds) d.add(id, null);
        return d;
    }

    private String token(DeviceCookieData data) {
        return LogoutAll.token(keys, "scoutid", data, "browser", 1000);
    }

    private boolean valid(DeviceCookieData data, String browser, String posted, long now) {
        return LogoutAll.valid(keys, "scoutid", data, browser, posted, now);
    }

    @Test
    void theTokenBelongsToTheAccountsOfTheBrowserInThisRealm() {
        String token = token(accounts("a", "b"));
        assertEquals(token, token(accounts("b", "a")), "the order is not part of it");
        assertNotEquals(token, token(accounts("a")));
        assertNotEquals(token, LogoutAll.token(keys, "other", accounts("a", "b"), "browser", 1000));
        DeviceCookieKeys other = new DeviceCookieKeys(Map.of(DeviceCookieKeys.ACTIVE, "ffffffffffffffffffffffffffffffff"));
        assertNotEquals(token, LogoutAll.token(other, "scoutid", accounts("a", "b"), "browser", 1000));
    }

    @Test
    void theTokenWorksOnlyInItsBrowserAndOnlyForAWhile() {
        DeviceCookieData data = accounts("a");
        String token = token(data);
        assertTrue(valid(data, "browser", token, 999));
        assertFalse(valid(data, "browser", token, 1000), "expired");
        assertFalse(valid(data, "another-browser", token, 999));
        assertFalse(valid(data, null, token, 999));
        assertFalse(valid(data, "browser", "2000" + token.substring(token.indexOf('.')), 999), "a later expiry breaks the MAC");
        for (String forged : new String[] {null, "", "forged", ".", "x.y"}) assertFalse(valid(data, "browser", forged, 999), forged);
    }
}
