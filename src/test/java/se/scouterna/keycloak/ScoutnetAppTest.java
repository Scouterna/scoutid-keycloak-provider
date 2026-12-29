package se.scouterna.keycloak;

import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class ScoutnetAppTest {

    private static ScoutnetApp app(String deployment) {
        return ScoutnetApp.from(Map.of(ScoutnetApp.VARIABLE, deployment));
    }

    @Test
    void eachDeploymentHasItsOwnAppAndProductionKeepsItsName() {
        record Row(String deployment, String id, String name) {}
        for (Row row : List.of(
                new Row(null, "scoutid-keycloak-scoutid", "ScoutID"),
                new Row("", "scoutid-keycloak-scoutid", "ScoutID"),
                new Row("  ", "scoutid-keycloak-scoutid", "ScoutID"),
                new Row("dev", "scoutid-keycloak-dev-scoutid", "ScoutID (dev)"),
                new Row("pr-12", "scoutid-keycloak-pr-12-scoutid", "ScoutID (pr-12)"),
                new Row("a".repeat(20), "scoutid-keycloak-" + "a".repeat(20) + "-scoutid", "ScoutID (" + "a".repeat(20) + ")"))) {
            ScoutnetApp app = row.deployment() == null ? ScoutnetApp.from(Map.of()) : app(row.deployment());
            assertEquals(row.id(), app.id("scoutid"), row.toString());
            assertEquals(row.name(), app.name(), row.toString());
        }
        for (String name : new String[] {"Dev", "dev ", "test_1", "dev.example", "å", "a".repeat(21)}) {
            assertThrows(IllegalStateException.class, () -> app(name), name);
        }
    }
}
