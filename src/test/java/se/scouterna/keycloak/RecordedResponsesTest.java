package se.scouterna.keycloak;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import se.scouterna.keycloak.client.dto.AuthResponse;
import se.scouterna.keycloak.client.dto.ErrorResponse;
import se.scouterna.keycloak.client.dto.Profile;
import se.scouterna.keycloak.client.dto.Roles;

import java.io.InputStream;

import static org.junit.jupiter.api.Assertions.*;

/** The DTOs against what Scoutnet really answers (src/test/resources/scoutnet/). */
class RecordedResponsesTest {

    private static final ObjectMapper MAPPER = new ObjectMapper()
        .configure(DeserializationFeature.ACCEPT_EMPTY_ARRAY_AS_NULL_OBJECT, true);

    private static <T> T body(String name, Class<T> type) throws Exception {
        try (InputStream in = RecordedResponsesTest.class.getResourceAsStream("/scoutnet/" + name + ".json")) {
            return MAPPER.treeToValue(MAPPER.readTree(in).get("body"), type);
        }
    }

    @Test
    void aTokenAndItsMember() throws Exception {
        for (String name : new String[] {"authenticate_ok", "authenticate_ok_minor", "refresh_token_ok"}) {
            AuthResponse auth = body(name, AuthResponse.class);

            assertFalse(auth.getToken().isEmpty(), name);
            assertTrue(auth.getMember().getMemberNo() > 0, name);
        }
    }

    @Test
    void profileAndRolesBecomeMemberships() throws Exception {
        assertMemberships("", "Å");
        assertMemberships("_minor", "Ö");
    }

    private static void assertMemberships(String member, String initial) throws Exception {
        Profile profile = body("profile_ok" + member, Profile.class);
        Roles roles = body("user_roles_ok" + member, Roles.class);

        JsonNode memberships = MAPPER.readTree(ScoutnetProfileSync.buildMembershipsJson(profile, roles));

        assertTrue(profile.getMemberNo() > 0);
        assertTrue(profile.getFirstName().startsWith(initial), "escaped letters are decoded");
        assertNull(profile.getScouternaEmail(), "contact_info is [] when empty");
        assertTrue(memberships.path("groups").path("999").path("is_primary").asBoolean());
        for (String kind : new String[] {"troops", "patrols", "organisations", "regions"}) {
            assertTrue(memberships.path(kind).isObject(), kind + " is an object also when Scoutnet sends []");
        }
    }

    @Test
    void anErrorNamesItsReason() throws Exception {
        assertEquals("Incorrect login: Invalid username or password",
            body("authenticate_wrong_password", ErrorResponse.class).getSafeErrorMessage());
    }
}
