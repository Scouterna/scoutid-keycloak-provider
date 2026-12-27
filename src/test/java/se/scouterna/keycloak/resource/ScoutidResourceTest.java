package se.scouterna.keycloak.resource;

import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;

class ScoutidResourceTest {

    @Test
    void theVersionComesFromTheEnvironment() {
        assertEquals("1.4.2", ScoutidResourceProviderFactory.versionFrom(Map.of("SCOUTID_VERSION", " 1.4.2\n")));
    }

    @Test
    void withoutAVersionItIsUnknown() {
        assertEquals("unknown", ScoutidResourceProviderFactory.versionFrom(Map.of()));
        assertEquals("unknown", ScoutidResourceProviderFactory.versionFrom(Map.of("SCOUTID_VERSION", "  ")));
    }

    @Test
    void theAnswerHoldsTheVersionAndNothingElse() {
        assertEquals(Map.of("version", "1.4.2"), new ScoutidResource(null, "1.4.2", null).version());
    }
}
