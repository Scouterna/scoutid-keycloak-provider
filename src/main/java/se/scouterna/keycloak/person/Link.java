package se.scouterna.keycloak.person;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * A link from a person user to a member account (design doc, "Two kinds of BankID link"). Stored as one
 * multi-valued attribute value {@code type|memberNo|source|created} on the person user.
 */
public record Link(Type type, String memberNo, Source source, Instant created) {

    /** SELF: the person is the account holder. GUARDIAN: the person may act for the account. */
    public enum Type { SELF, GUARDIAN }

    /** MANUAL: created by a user action in ScoutID. SCOUTNET: synced from Scoutnet's link endpoint (a cache). */
    public enum Source { MANUAL, SCOUTNET }

    public String encode() {
        return type.name().toLowerCase() + "|" + memberNo + "|" + source.name().toLowerCase() + "|" + created;
    }

    /** @return null for a malformed value. */
    public static Link decode(String s) {
        try {
            String[] p = s.split("\\|");
            return new Link(Type.valueOf(p[0].toUpperCase()), p[1], Source.valueOf(p[2].toUpperCase()), Instant.parse(p[3]));
        } catch (RuntimeException e) {
            return null;
        }
    }

    /** Result of {@link #merge}: the new link set, and the members that appeared or disappeared. */
    public record Merge(List<Link> links, List<Link> added, List<Link> removed) {}

    /**
     * Applies a Scoutnet answer (the source of truth, D14) to the stored links. Scoutnet-sourced links are
     * replaced by the answer. Manual links stay, unless Scoutnet now lists the same member, in which case
     * Scoutnet takes over (source and type). A person has at most one link per member.
     */
    public static Merge merge(List<Link> existing, List<Link> fromScoutnet) {
        Map<String, Link> old = new LinkedHashMap<>();
        existing.forEach(l -> old.put(l.memberNo(), l));
        Map<String, Link> out = new LinkedHashMap<>();
        old.values().stream().filter(l -> l.source() == Source.MANUAL).forEach(l -> out.put(l.memberNo(), l));
        for (Link f : fromScoutnet) {
            Link prev = old.get(f.memberNo());
            out.put(f.memberNo(), prev != null && prev.type() == f.type() ? new Link(f.type(), f.memberNo(), f.source(), prev.created()) : f);
        }
        List<Link> added = new ArrayList<>();
        out.values().stream().filter(l -> !old.containsKey(l.memberNo())).forEach(added::add);
        List<Link> removed = old.values().stream().filter(l -> !out.containsKey(l.memberNo())).toList();
        return new Merge(List.copyOf(out.values()), added, removed);
    }
}
