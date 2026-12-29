package se.scouterna.keycloak;

import org.junit.jupiter.api.Test;
import org.keycloak.models.UserModel;

import java.lang.reflect.Proxy;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/** The pure logic of the cookie authenticator: when it fetches, and the old usernames it renames. */
class ScoutnetCookieAuthenticatorTest {

    @Test
    void aFetchIsNeededWhenTheLastOneIsTooOld() {
        record Row(String what, Long secondsAgo, int intervalMinutes, boolean needed) {}
        for (Row row : List.of(
                new Row("never fetched", null, 60, true),
                new Row("interval exceeded", 7200L, 60, true),
                new Row("within the interval", 300L, 60, false),
                new Row("exactly at the interval", 3600L, 60, true),
                new Row("zero interval", 0L, 0, true),
                new Row("one minute, recent", 30L, 1, false),
                new Row("one minute, old", 120L, 1, true))) {
            String last = row.secondsAgo() == null ? null : String.valueOf(System.currentTimeMillis() - row.secondsAgo() * 1000);
            assertEquals(row.needed(), ScoutnetProfileSync.isFetchNeeded(last, row.intervalMinutes()), row.what());
        }
        assertTrue(ScoutnetProfileSync.isFetchNeeded("not-a-number", 60), "an invalid timestamp");

        // the time written at a password login is what the throttle reads
        Map<String, String> attributes = new HashMap<>();
        UserModel user = (UserModel) Proxy.newProxyInstance(UserModel.class.getClassLoader(), new Class<?>[] {UserModel.class},
            (proxy, method, args) -> switch (method.getName()) {
                case "setSingleAttribute" -> attributes.put((String) args[0], (String) args[1]);
                case "getId" -> "user-id";
                case "getFirstAttribute" -> attributes.get((String) args[0]);
                default -> throw new UnsupportedOperationException(method.getName());
            });
        ScoutnetProfileSync.recordFetch(user);
        assertFalse(ScoutnetProfileSync.isFetchNeeded(user.getFirstAttribute(ScoutnetProfileSync.LAST_FETCH_ATTRIBUTE), 60));
    }

    @Test
    void aLegacyUsernameIsMigrated() {
        ScoutnetCookieAuthenticator authenticator = new ScoutnetCookieAuthenticator();
        assertTrue(authenticator.needsUsernameMigration("scoutnet|1234567"));
        assertFalse(authenticator.needsUsernameMigration("1234567@scoutnet"));
        assertFalse(authenticator.needsUsernameMigration(null));
        assertEquals("1234567@scoutnet", authenticator.migrateUsername("scoutnet|1234567"));
    }
}
