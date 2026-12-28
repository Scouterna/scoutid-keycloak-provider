package se.scouterna.keycloak;

import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class ScoutnetAppTest {

    private static ScoutnetApp app(String deployment) {
        return ScoutnetApp.from(Map.of(ScoutnetApp.VARIABLE, deployment));
    }

    @Test
    void productionKeepsItsAppIdAndName() {
        for (ScoutnetApp app : new ScoutnetApp[] {ScoutnetApp.from(Map.of()), app(""), app("  ")}) {
            assertEquals("scoutid-keycloak-scoutid", app.id("scoutid"));
            assertEquals("ScoutID", app.name());
        }
    }

    @Test
    void anotherDeploymentHasItsOwn() {
        assertEquals("scoutid-keycloak-dev-scoutid", app("dev").id("scoutid"));
        assertEquals("ScoutID (dev)", app("dev").name());
        assertEquals("ScoutID (pr-12)", app("pr-12").name());
        assertEquals("ScoutID (" + "a".repeat(20) + ")", app("a".repeat(20)).name());
    }

    @Test
    void anInvalidNameIsRefused() {
        for (String name : new String[] {"Dev", "dev ", "test_1", "dev.example", "å", "a".repeat(21)}) {
            assertThrows(IllegalStateException.class, () -> app(name), name);
        }
    }
}
