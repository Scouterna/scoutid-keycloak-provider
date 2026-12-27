package se.scouterna.keycloak;

import org.junit.jupiter.api.Test;
import se.scouterna.keycloak.ScoutnetProfileSync.StoredKeyFetch;
import se.scouterna.keycloak.client.ScoutnetClient;
import se.scouterna.keycloak.client.ScoutnetClient.Reply;

import java.time.Duration;
import java.util.Map;

import static se.scouterna.keycloak.ScoutnetProfileSync.StoredKeyFetch.Status.REJECTED;
import static se.scouterna.keycloak.ScoutnetProfileSync.StoredKeyFetch.Status.UNAVAILABLE;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/** How Scoutnet's answers to a fetch with the stored key are told apart. */
class ScoutnetFetchStatusTest {

    private static final String PROFILE = "{\"member_no\":9100001}";

    private static StoredKeyFetch fetch(Reply profile, Reply refresh, Reply roles) {
        ScoutnetClient client = new ScoutnetClient() {
            @Override
            public Reply profile(String token, Duration timeout, String correlationId) {
                return profile;
            }

            @Override
            public Reply refreshToken(String token, Duration timeout, String correlationId) {
                return refresh;
            }

            @Override
            public Reply roles(String token, Duration timeout, String correlationId) {
                return roles;
            }
        };
        return new ScoutnetProfileSync(client, null).fetch("key", "test");
    }

    private static Reply reply(int status) {
        return new Reply(status, status == 200 ? "{}" : null);
    }

    @Test
    void aDefiniteNoIsARejectionAndAnythingElseIsNot() {
        Map.of(400, REJECTED, 404, REJECTED, 410, REJECTED, 429, UNAVAILABLE, 500, UNAVAILABLE, 503, UNAVAILABLE, 0, UNAVAILABLE)
            .forEach((status, expected) -> {
                assertEquals(expected, fetch(reply(status), null, null).status(), "profile " + status);
                StoredKeyFetch roles = fetch(new Reply(200, PROFILE), null, reply(status));
                assertEquals(expected, roles.status(), "roles " + status);
                assertNull(roles.result(), "nothing to sync, so the stored roles stay");
            });
    }

    @Test
    void aRefusedKeyThatCannotBeRenewedIsRejected() {
        assertEquals(StoredKeyFetch.Status.REJECTED, fetch(reply(401), reply(401), null).status());
        assertEquals(StoredKeyFetch.Status.UNAVAILABLE, fetch(reply(401), reply(503), null).status());
    }

    @Test
    void aRenewedKeyIsReturnedEvenWhenTheFetchFails() {
        StoredKeyFetch fetch = fetch(reply(403), new Reply(200, "new-key"), null);
        assertEquals(StoredKeyFetch.Status.REJECTED, fetch.status(), "refused with the new key too");
        assertEquals("new-key", fetch.newToken());
    }
}
