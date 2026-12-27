package se.scouterna.keycloak;

import org.keycloak.models.ClientModel;
import org.keycloak.models.RealmModel;

import java.util.Set;

/**
 * How old Scoutnet data may be in the tokens of a client. A client's security level is a default client
 * scope, so that administrators can set it in the console: {@value #LOW_SCOPE},
 * {@value #HIGH_SCOPE}, or neither for the standard level. The minutes of each level are realm
 * attributes ({@code scoutid.freshness.<level>.minutes}).
 *
 * <p>When Scoutnet is unavailable, stored data is still used, but only up to a hard cap on its
 * age ({@code scoutid.freshness.<level>.cap.minutes}; by default 24 hours for standard clients,
 * 7 days for low and none for high).
 */
final class DataFreshness {

    static final String LOW_SCOPE = "scoutid-level-low";
    static final String HIGH_SCOPE = "scoutid-level-high";

    enum SecurityLevel {
        LOW(24 * 60, 7 * 24 * 60), STANDARD(60, 24 * 60), HIGH(15, 0);

        final int defaultMinutes;
        final int defaultCapMinutes;

        SecurityLevel(int defaultMinutes, int defaultCapMinutes) {
            this.defaultMinutes = defaultMinutes;
            this.defaultCapMinutes = defaultCapMinutes;
        }

        String realmAttribute() {
            return prefix() + "minutes";
        }

        String capAttribute() {
            return prefix() + "cap.minutes";
        }

        private String prefix() {
            return "scoutid.freshness." + name().toLowerCase(java.util.Locale.ROOT) + ".";
        }
    }

    private DataFreshness() {
    }

    /** With both scopes assigned, the stricter level wins. */
    static SecurityLevel securityLevel(Set<String> defaultScopes) {
        if (defaultScopes.contains(HIGH_SCOPE)) return SecurityLevel.HIGH;
        return defaultScopes.contains(LOW_SCOPE) ? SecurityLevel.LOW : SecurityLevel.STANDARD;
    }

    static int minutes(RealmModel realm, ClientModel client) {
        SecurityLevel securityLevel = securityLevel(client.getClientScopes(true).keySet());
        return realm.getAttribute(securityLevel.realmAttribute(), securityLevel.defaultMinutes);
    }

    /**
     * Whether data fetched at {@code lastFetch} may still be issued to this client when Scoutnet
     * is unavailable: it is fresh enough for the client, or younger than the cap of its level.
     */
    static boolean usableWithoutScoutnet(RealmModel realm, ClientModel client, String lastFetch) {
        SecurityLevel securityLevel = securityLevel(client.getClientScopes(true).keySet());
        int cap = realm.getAttribute(securityLevel.capAttribute(), securityLevel.defaultCapMinutes);
        return !ScoutnetProfileSync.isFetchNeeded(lastFetch, Math.max(minutes(realm, client), cap));
    }
}
