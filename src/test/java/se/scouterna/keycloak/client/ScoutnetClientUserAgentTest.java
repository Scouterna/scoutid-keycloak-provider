package se.scouterna.keycloak.client;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static se.scouterna.keycloak.client.ScoutnetClient.LOGIN_USER_AGENT;
import static se.scouterna.keycloak.client.ScoutnetClient.PERSISTENT_USER_AGENT;
import static se.scouterna.keycloak.client.ScoutnetClient.loginUserAgent;

class ScoutnetClientUserAgentTest {

    private static String token(String payload) {
        return "header." + Base64.getUrlEncoder().withoutPadding()
            .encodeToString(payload.getBytes(StandardCharsets.UTF_8)) + ".signature";
    }

    @Test
    void aLoginTokenIsUsedWithTheUserAgentItWasIssuedTo() {
        // payloads shaped like Scoutnet's
        assertEquals(LOGIN_USER_AGENT, loginUserAgent(token("{\"user_id\":1,\"app_id\":null,\"exp\":2}")));
        assertEquals(PERSISTENT_USER_AGENT, loginUserAgent(token("{\"user_id\":1,\"app_id\":\"scoutid-keycloak-scoutid\"}")));
    }

    @Test
    void anUnreadableTokenCountsAsAPersistentOne() {
        for (String token : new String[] {"", "opaque", "a.!!!.c", token("not json"), token("{}")}) {
            assertEquals(PERSISTENT_USER_AGENT, loginUserAgent(token), token);
        }
    }
}
