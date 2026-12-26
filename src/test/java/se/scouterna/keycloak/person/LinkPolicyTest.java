package se.scouterna.keycloak.person;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;
import static se.scouterna.keycloak.person.LinkPolicy.Assurance.EID;
import static se.scouterna.keycloak.person.LinkPolicy.Assurance.SCOUTNET_PASSWORD;

class LinkPolicyTest {
    @Test
    void bothAssurancesMayUseExistingLinks() {
        for (LinkPolicy.Assurance a : LinkPolicy.Assurance.values()) {
            for (Link.Type t : Link.Type.values()) assertTrue(LinkPolicy.mayUseLink(a, t));
        }
    }

    @Test
    void creatingAGuardianLinkNeedsAnEid() {
        assertTrue(LinkPolicy.mayCreateGuardianLink(EID));
        assertFalse(LinkPolicy.mayCreateGuardianLink(SCOUTNET_PASSWORD));
    }

    @Test
    void unknownAssuranceIsTheWeakest() {
        assertEquals(SCOUTNET_PASSWORD, LinkPolicy.Assurance.fromId(null));
        assertEquals(SCOUTNET_PASSWORD, LinkPolicy.Assurance.fromId("whatever"));
        assertEquals(EID, LinkPolicy.Assurance.fromId("eid"));
    }
}
