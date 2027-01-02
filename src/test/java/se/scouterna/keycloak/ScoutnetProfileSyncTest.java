package se.scouterna.keycloak;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import se.scouterna.keycloak.client.dto.Group;
import se.scouterna.keycloak.client.dto.GroupMembership;
import se.scouterna.keycloak.client.dto.Memberships;
import se.scouterna.keycloak.client.dto.Profile;
import se.scouterna.keycloak.client.dto.Roles;

import java.io.InputStream;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class ScoutnetProfileSyncTest {

    private static final ObjectMapper MAPPER = new ObjectMapper()
        .configure(DeserializationFeature.ACCEPT_EMPTY_ARRAY_AS_NULL_OBJECT, true);

    private static final String FIXTURES = "/fixtures/buildMembershipsJson/";

    private <T> T loadFixture(String filename, Class<T> type) throws Exception {
        try (InputStream in = getClass().getResourceAsStream(FIXTURES + filename)) {
            assertNotNull(in, "Missing fixture: " + filename);
            return MAPPER.readValue(in, type);
        }
    }

    private JsonNode loadExpected(String filename) throws Exception {
        try (InputStream in = getClass().getResourceAsStream(FIXTURES + filename)) {
            assertNotNull(in, "Missing fixture: " + filename);
            return MAPPER.readTree(in);
        }
    }

    @Test
    void buildMembershipsJson_fullScenario() throws Exception {
        Profile profile = loadFixture("profile_input.json", Profile.class);
        Roles roles = loadFixture("roles_input.json", Roles.class);

        String result = ScoutnetProfileSync.buildMembershipsJson(profile, roles);

        assertNotNull(result);
        assertEquals(loadExpected("expected_output.json"), MAPPER.readTree(result));
    }

    @Test
    void incompleteInput() throws Exception {
        Profile profile = loadFixture("profile_input.json", Profile.class);
        Roles roles = loadFixture("roles_input.json", Roles.class);

        JsonNode root = MAPPER.readTree(ScoutnetProfileSync.buildMembershipsJson(profile, null));
        for (String kind : new String[] {"groups", "troops", "patrols", "organisations", "regions", "districts", "corps", "networks"}) {
            assertTrue(root.has(kind), "no roles: " + kind + " is still there");
        }
        assertFalse(root.has("projects"), "projects have a claim of their own, project_roles");
        assertTrue(root.path("troops").isEmpty(), "no roles: no troops");

        root = MAPPER.readTree(ScoutnetProfileSync.buildMembershipsJson(profile, roles));
        assertEquals(List.of("group_committee_2", "it_manager", "nomination_committee", "recruitment_responsible"),
            root.path("groups").path("999").path("roles").findValuesAsText("key"), "group roles sorted by key");
        JsonNode troop = root.path("troops").path("12346");
        assertTrue(troop.path("groupId").isNull(), "a troop of a group not in the profile");
        assertFalse(troop.has("name"), "a troop of a group not in the profile");

        profile.setRoleSummary(null);
        JsonNode groupRoles = MAPPER.readTree(ScoutnetProfileSync.buildMembershipsJson(profile, roles))
            .path("groups").path("999").path("roles");
        assertTrue(groupRoles.size() > 0);
        for (JsonNode role : groupRoles) assertFalse(role.has("name"), "no role summary: no role names");

        Profile empty = new Profile();
        empty.setMemberships(null);
        root = MAPPER.readTree(ScoutnetProfileSync.buildMembershipsJson(empty, null));
        for (String kind : new String[] {"groups", "troops", "organisations", "regions"}) {
            assertTrue(root.has(kind) && root.path(kind).isEmpty(), "no memberships: " + kind);
        }
    }

    @Test
    void projectRoles() throws Exception {
        Roles roles = loadFixture("roles_input.json", Roles.class);
        assertEquals(List.of("54321:api_admin", "54321:project_admin", "54322:leader"),
            ScoutnetProfileSync.buildProjectRoles(roles));

        assertEquals(List.of(), ScoutnetProfileSync.buildProjectRoles(null), "no answer about roles");
        // Scoutnet writes an empty object as []
        for (String none : new String[] {"{}", "{\"project\": []}", "{\"project\": {\"54321\": []}}"}) {
            assertEquals(List.of(), ScoutnetProfileSync.buildProjectRoles(MAPPER.readValue(none, Roles.class)), none);
        }
    }

    @Test
    void buildMembershipsJson_oversizedPayload_fallsBackToGroupsOnlyWithError() throws Exception {
        Profile profile = new Profile();
        Memberships memberships = new Memberships();
        Map<String, GroupMembership> groupMap = new LinkedHashMap<>();
        GroupMembership membership = new GroupMembership();
        membership.setPrimary(true);
        Group group = new Group();
        group.setName("Scoutkåren Mälarscouterna");
        group.setGroupNo(999);
        membership.setGroup(group);
        groupMap.put("999", membership);
        memberships.setGroup(groupMap);
        profile.setMemberships(memberships);

        // A large organisation-roles map, unrelated to groups, that alone pushes the payload past 2048 chars.
        Roles roles = new Roles();
        Map<String, Map<String, String>> organisation = new LinkedHashMap<>();
        for (int i = 0; i < 60; i++) {
            Map<String, String> orgRoles = new LinkedHashMap<>();
            orgRoles.put(String.valueOf(1000 + i), "board_member_role_" + i);
            organisation.put(String.valueOf(i), orgRoles);
        }
        roles.setOrganisation(organisation);

        String result = ScoutnetProfileSync.buildMembershipsJson(profile, roles);
        assertNotNull(result);
        assertTrue(result.length() <= 2048, "fallback payload should fit within the Keycloak attribute limit");
        JsonNode root = MAPPER.readTree(result);
        assertTrue(root.has("groups"), "groups should still be present in the fallback payload");
        assertEquals(1, root.path("groups").size());
        assertTrue(root.has("error"), "error marker should be present when falling back");
        assertFalse(root.has("organisations"), "non-group fields should be dropped in the fallback payload");
        assertFalse(root.has("troops"));
        assertFalse(root.has("projects"));
    }
}
