package se.scouterna.keycloak.person;

import org.junit.jupiter.api.Test;

import java.time.Instant;

import static org.junit.jupiter.api.Assertions.*;

/** D24: the person username is derived from the self link, never the other way round. */
class PersonUsernameTest {
    private static final String ID = "0b0e3f9a-6f3e-4d3a-9a52-2b7f0d9c1e11";

    @Test
    void withoutSelfLinkItIsPrefixedWithTheUserId() {
        assertEquals("p-" + ID + "@eid", PersonUsers.username(ID, null));
    }

    @Test
    void withSelfLinkItIsTheMemberNumber() {
        Link self = new Link(Link.Type.SELF, "9100001", Link.Source.MANUAL, Instant.EPOCH);
        assertEquals("9100001@eid", PersonUsers.username(ID, self));
    }

    @Test
    void removingTheSelfLinkRestoresTheOriginalName() {
        Link self = new Link(Link.Type.SELF, "9100001", Link.Source.SCOUTNET, Instant.EPOCH);
        String before = PersonUsers.username(ID, null);
        assertNotEquals(before, PersonUsers.username(ID, self));
        assertEquals(before, PersonUsers.username(ID, null));
    }

    @Test
    void theTwoFormsCanNeverCollide() {
        assertTrue(PersonUsers.username(ID, null).startsWith("p-"));
        assertTrue(PersonUsers.username(ID, new Link(Link.Type.SELF, "9100001", Link.Source.MANUAL, Instant.EPOCH)).matches("\\d+@eid"));
    }
}
