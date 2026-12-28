package se.scouterna.keycloak;

import org.junit.jupiter.api.Test;
import se.scouterna.keycloak.ScoutnetProfileSync.StoredKeyFetch;
import se.scouterna.keycloak.client.ScoutnetClient;
import se.scouterna.keycloak.client.ScoutnetClient.Reply;

import java.time.Duration;
import java.util.Map;

import static se.scouterna.keycloak.ScoutnetProfileSync.StoredKeyFetch.Status.REJECTED;
import static se.scouterna.keycloak.ScoutnetProfileSync.StoredKeyFetch.Status.REVOKED;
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
    void onlyARenewalAnswered401Or403MeansTheKeyIsRevoked() {
        Map.of(401, REVOKED, 403, REVOKED, 400, REJECTED, 404, REJECTED, 405, REJECTED, 410, REJECTED, 429, UNAVAILABLE,
                503, UNAVAILABLE)
            .forEach((status, expected) ->
                assertEquals(expected, fetch(reply(401), reply(status), null).status(), "renewal " + status));
        assertEquals(REJECTED, fetch(reply(404), null, null).status(), "404 on the profile");
    }

    @Test
    void anAnswerWithoutAMemberIsNoProfile() {
        for (String body : new String[] {"null", "false", "true", "1", "\"text\"", "[]", "{}", "<html>"}) {
            StoredKeyFetch fetch = fetch(new Reply(200, body), null, new Reply(200, "{}"));
            assertEquals(UNAVAILABLE, fetch.status(), body);
            assertNull(fetch.result(), body);
        }
    }

    @Test
    void aRenewedKeyIsReturnedEvenWhenTheFetchFails() {
        StoredKeyFetch fetch = fetch(reply(403), new Reply(200, "new-key"), null);
        assertEquals(StoredKeyFetch.Status.REJECTED, fetch.status(), "refused with the new key too");
        assertEquals("new-key", fetch.newToken());
    }
}
