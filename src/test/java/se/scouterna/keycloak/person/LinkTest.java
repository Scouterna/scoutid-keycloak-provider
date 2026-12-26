package se.scouterna.keycloak.person;

import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;
import static se.scouterna.keycloak.person.Link.Source.MANUAL;
import static se.scouterna.keycloak.person.Link.Source.SCOUTNET;
import static se.scouterna.keycloak.person.Link.Type.GUARDIAN;
import static se.scouterna.keycloak.person.Link.Type.SELF;

class LinkTest {
    private static final Instant T1 = Instant.parse("2026-01-01T00:00:00Z");
    private static final Instant T2 = Instant.parse("2026-02-01T00:00:00Z");

    private static Link link(Link.Type t, String no, Link.Source s, Instant at) {
        return new Link(t, no, s, at);
    }

    @Test
    void encodeDecodeRoundTrip() {
        Link l = link(GUARDIAN, "9100005", MANUAL, T1);
        assertEquals("guardian|9100005|manual|2026-01-01T00:00:00Z", l.encode());
        assertEquals(l, Link.decode(l.encode()));
        assertNull(Link.decode("garbage"));
        assertNull(Link.decode("self|1|nope|2026-01-01T00:00:00Z"));
    }

    @Test
    void scoutnetAnswerReplacesScoutnetLinksAndKeepsManualOnes() {
        List<Link> existing = List.of(link(GUARDIAN, "1", SCOUTNET, T1), link(GUARDIAN, "2", MANUAL, T1));
        Link.Merge m = Link.merge(existing, List.of(link(GUARDIAN, "3", SCOUTNET, T2)));
        assertEquals(List.of("2", "3"), m.links().stream().map(Link::memberNo).toList());
        assertEquals(List.of("3"), m.added().stream().map(Link::memberNo).toList());
        assertEquals(List.of("1"), m.removed().stream().map(Link::memberNo).toList());
    }

    @Test
    void scoutnetTakesOverAManualLinkWithoutCallingItNew() {
        Link.Merge m = Link.merge(List.of(link(GUARDIAN, "2", MANUAL, T1)), List.of(link(GUARDIAN, "2", SCOUTNET, T2)));
        assertEquals(List.of(link(GUARDIAN, "2", SCOUTNET, T1)), m.links());
        assertTrue(m.added().isEmpty());
        assertTrue(m.removed().isEmpty());
    }

    @Test
    void scoutnetWinsWhenTheTypeDiffers() {
        Link.Merge m = Link.merge(List.of(link(GUARDIAN, "2", MANUAL, T1)), List.of(link(SELF, "2", SCOUTNET, T2)));
        assertEquals(List.of(link(SELF, "2", SCOUTNET, T2)), m.links());
    }

    @Test
    void emptyAnswerRemovesScoutnetLinksOnly() {
        Link.Merge m = Link.merge(List.of(link(SELF, "1", SCOUTNET, T1), link(GUARDIAN, "2", MANUAL, T1)), List.of());
        assertEquals(List.of("2"), m.links().stream().map(Link::memberNo).toList());
        assertEquals(1, m.removed().size());
    }

    @Test
    void aTypeChangeRemovesTheOldLinkSoItsSessionsEnd() {
        Link.Merge m = Link.merge(List.of(link(GUARDIAN, "2", SCOUTNET, T1)), List.of(link(SELF, "2", SCOUTNET, T2)));
        assertEquals(List.of(GUARDIAN), m.removed().stream().map(Link::type).toList());
        assertEquals(List.of(SELF), m.added().stream().map(Link::type).toList());
    }

    @Test
    void memberNumbersAreDigitsOnly() {
        assertThrows(IllegalArgumentException.class, () -> link(GUARDIAN, "1|self", MANUAL, T1));
        assertNull(Link.decode("guardian|12x|manual|2026-01-01T00:00:00Z"));
    }
}
