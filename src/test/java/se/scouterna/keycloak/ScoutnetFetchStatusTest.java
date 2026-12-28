package se.scouterna.keycloak;

import org.junit.jupiter.api.Test;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import se.scouterna.keycloak.ScoutnetProfileSync.StoredKeyFetch;
import se.scouterna.keycloak.client.ScoutnetClient;
import se.scouterna.keycloak.client.ScoutnetClient.Reply;

import java.io.InputStream;
import java.time.Duration;
import java.util.Map;

import static se.scouterna.keycloak.ScoutnetProfileSync.StoredKeyFetch.Status.REJECTED;
import static se.scouterna.keycloak.ScoutnetProfileSync.StoredKeyFetch.Status.REVOKED;
import static se.scouterna.keycloak.ScoutnetProfileSync.StoredKeyFetch.Status.UNAVAILABLE;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** How Scoutnet's answers to a fetch with the stored key are told apart. */
class ScoutnetFetchStatusTest {

    private static final String PROFILE = "{\"member_no\":9100001}";

    private static StoredKeyFetch fetch(Reply profile, Reply roles) {
        ScoutnetClient client = new ScoutnetClient() {
            @Override
            public Reply profile(String token, Duration timeout, String correlationId) {
                return profile;
            }

            @Override
            public Reply roles(String token, Duration timeout, String correlationId) {
                return roles;
            }
        };
        return new ScoutnetProfileSync(client, null).fetch("key", "test");
    }

    private static Reply reply(int status) {
        return new Reply(status, null, status == 200 ? "{}" : null);
    }

    private static Reply ok(String body) {
        return new Reply(200, "application/json", body);
    }

    /** The answer on the profile, and on the roles after a good profile. */
    private static void assertStatus(StoredKeyFetch.Status expected, Reply failed, String what) {
        assertEquals(expected, fetch(failed, null).status(), "profile: " + what);
        StoredKeyFetch roles = fetch(ok(PROFILE), failed);
        assertEquals(expected, roles.status(), "roles: " + what);
        assertNull(roles.result(), "nothing to sync, so the stored roles stay");
    }

    @Test
    void aDefiniteNoIsARejectionAndAnythingElseIsNot() {
        Map.of(400, REJECTED, 401, REJECTED, 403, REJECTED, 404, REJECTED, 410, REJECTED, 429, UNAVAILABLE,
                500, UNAVAILABLE, 503, UNAVAILABLE, 0, UNAVAILABLE)
            .forEach((status, expected) -> assertStatus(expected, reply(status), String.valueOf(status)));
    }

    @Test
    void scoutnetsOwn401MeansTheKeyIsDead() throws Exception {
        for (String name : new String[] {"profile_invalid_token", "profile_unrecognised_token"}) {
            assertStatus(REVOKED, recorded(name), name);
        }
        assertStatus(REVOKED, new Reply(401, "application/json; charset=utf-8", "{\"err\":\"Invalid token\"}"), "charset");
        assertStatus(REVOKED, new Reply(401, "application/json", "{\"err\":\"Token expired\"}"), "another wording");
    }

    @Test
    void onlyThatAnswerMeansTheKeyIsDead() throws Exception {
        String err = recorded("profile_invalid_token").body();
        assertStatus(REJECTED, new Reply(401, "text/html", "<html>401 Authorization Required</html>"), "a proxy's page");
        assertStatus(REJECTED, new Reply(401, "text/html", err), "not JSON by type");
        assertStatus(REJECTED, new Reply(401, null, err), "no content type");
        for (String body : new String[] {null, "", "<html>", "null", "[]", "{}", "{\"err\":1}", "{\"message\":\"no\"}"}) {
            assertStatus(REJECTED, new Reply(401, "application/json", body), body);
        }
        assertStatus(REJECTED, new Reply(403, "application/json", err), "403");
        assertStatus(UNAVAILABLE, new Reply(503, "application/json", err), "503");
    }

    @Test
    void scoutnetReceivingNoTokenKeepsTheKey() throws Exception {
        // one was sent, so something on the way stripped it
        Reply noToken = recorded("profile_no_token");
        assertTrue(noToken.tokenNotReceived());
        assertStatus(REJECTED, noToken, "no token received");
    }

    private static Reply recorded(String name) throws Exception {
        ObjectMapper mapper = new ObjectMapper();
        try (InputStream in = ScoutnetFetchStatusTest.class.getResourceAsStream("/scoutnet/" + name + ".json")) {
            JsonNode answer = mapper.readTree(in);
            return new Reply(answer.get("status").asInt(), answer.get("headers").get("content-type").asText(),
                mapper.writeValueAsString(answer.get("body")));
        }
    }

    @Test
    void anAnswerWithoutAMemberIsNoProfile() {
        for (String body : new String[] {"null", "false", "true", "1", "\"text\"", "[]", "{}", "<html>"}) {
            StoredKeyFetch fetch = fetch(ok(body), ok("{}"));
            assertEquals(UNAVAILABLE, fetch.status(), body);
            assertNull(fetch.result(), body);
        }
    }
}
