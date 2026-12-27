package se.scouterna.keycloak;

import org.junit.jupiter.api.Test;
import org.keycloak.models.ClientModel;
import org.keycloak.models.RealmModel;

import java.lang.reflect.Proxy;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DataFreshnessTest {

    @Test
    void standardWithoutAClassScope() {
        assertEquals(DataFreshness.SecurityLevel.STANDARD, DataFreshness.securityLevel(Set.of("profile", "email")));
    }

    @Test
    void classFromTheScope() {
        assertEquals(DataFreshness.SecurityLevel.LOW, DataFreshness.securityLevel(Set.of("scoutid-level-low")));
        assertEquals(DataFreshness.SecurityLevel.HIGH, DataFreshness.securityLevel(Set.of("scoutid-level-high")));
    }

    @Test
    void theStricterClassWins() {
        assertEquals(DataFreshness.SecurityLevel.HIGH,
            DataFreshness.securityLevel(Set.of("scoutid-level-low", "scoutid-level-high")));
    }

    @Test
    void defaultsAndRealmAttributeNames() {
        assertEquals(1440, DataFreshness.SecurityLevel.LOW.defaultMinutes);
        assertEquals(60, DataFreshness.SecurityLevel.STANDARD.defaultMinutes);
        assertEquals(15, DataFreshness.SecurityLevel.HIGH.defaultMinutes);
        assertEquals("scoutid.freshness.high.minutes", DataFreshness.SecurityLevel.HIGH.realmAttribute());
        assertEquals("scoutid.freshness.high.cap.minutes", DataFreshness.SecurityLevel.HIGH.capAttribute());
    }

    @Test
    void withoutScoutnetStoredDataIsUsedUpToTheCapOfTheClass() {
        assertUsable(Set.of(), 23 * 60, true);
        assertUsable(Set.of(), 25 * 60, false);
        assertUsable(Set.of("scoutid-level-low"), 6 * 24 * 60, true);
        assertUsable(Set.of("scoutid-level-low"), 8 * 24 * 60, false);
        assertUsable(Set.of("scoutid-level-high"), 10, true); // still fresh enough
        assertUsable(Set.of("scoutid-level-high"), 16, false);
        assertFalse(DataFreshness.usableWithoutScoutnet(realm(Map.of()), client(Set.of()), null), "never fetched");
    }

    @Test
    void theRealmCanChangeTheCap() {
        RealmModel realm = realm(Map.of("scoutid.freshness.high.cap.minutes", 30));
        assertTrue(DataFreshness.usableWithoutScoutnet(realm, client(Set.of("scoutid-level-high")), minutesAgo(20)));
    }

    private static void assertUsable(Set<String> scopes, int ageMinutes, boolean expected) {
        assertEquals(expected, DataFreshness.usableWithoutScoutnet(realm(Map.of()), client(scopes), minutesAgo(ageMinutes)),
            scopes + " " + ageMinutes);
    }

    private static String minutesAgo(int minutes) {
        return String.valueOf(System.currentTimeMillis() - minutes * 60_000L);
    }

    private static RealmModel realm(Map<String, Integer> attributes) {
        return (RealmModel) Proxy.newProxyInstance(RealmModel.class.getClassLoader(), new Class<?>[] {RealmModel.class},
            (proxy, method, args) -> attributes.getOrDefault((String) args[0], (Integer) args[1]));
    }

    private static ClientModel client(Set<String> scopes) {
        return (ClientModel) Proxy.newProxyInstance(ClientModel.class.getClassLoader(), new Class<?>[] {ClientModel.class},
            (proxy, method, args) -> scopes.stream().collect(Collectors.toMap(s -> s, s -> "")));
    }
}
