package se.scouterna.keycloak.person;

import org.keycloak.events.EventBuilder;
import org.keycloak.events.EventType;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;

import java.util.UUID;

/**
 * Audit trail (design doc, "Audit", D22) as Keycloak events: type CUSTOM_REQUIRED_ACTION with the detail
 * {@code scoutid_event=<name>} and the details given. Never pass a personnummer here, not even hashed.
 * Names: link_created, link_removed, person_renamed, link_sync, guardian_session_opened, account_chosen,
 * delegated_session_refused.
 */
public final class Audit {

    public static final String DETAIL_EVENT = "scoutid_event";

    private Audit() {}

    /** A short random id to correlate the log lines of one request. */
    public static String correlationId() {
        return UUID.randomUUID().toString().substring(0, 8);
    }

    /** @param details alternating detail name and value */
    public static void log(KeycloakSession session, RealmModel realm, String userId, String name, String... details) {
        EventBuilder event = new EventBuilder(realm, session, session.getContext().getConnection())
            .event(EventType.CUSTOM_REQUIRED_ACTION).user(userId).detail(DETAIL_EVENT, name);
        ClientModel client = session.getContext().getClient();
        if (client != null) event.client(client);
        for (int i = 0; i + 1 < details.length; i += 2) event.detail(details[i], details[i + 1]);
        event.success();
    }
}
