package se.scouterna.keycloak.person;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class ScoutnetLinkSourceTest {
    @Test
    void onlyTheTwoDefinedRelationsAreLinks() {
        assertEquals(Link.Type.SELF, ScoutnetLinkSource.relation("self"));
        assertEquals(Link.Type.GUARDIAN, ScoutnetLinkSource.relation("guardian"));
    }

    @Test
    void anythingElseIsNotMappedToGuardian() {
        assertNull(ScoutnetLinkSource.relation("Guardian"));
        assertNull(ScoutnetLinkSource.relation("parent"));
        assertNull(ScoutnetLinkSource.relation(""));
        assertNull(ScoutnetLinkSource.relation(null));
    }
}
