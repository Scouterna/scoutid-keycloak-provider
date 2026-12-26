package se.scouterna.keycloak.person;

import org.jboss.logging.Logger;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.ModelDuplicateException;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;

import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Person users (D13, D23, D24): Keycloak users that stand for a verified personnummer, separate from member
 * accounts. Found by {@code pnr_hmac} ({@code <kid>.<hex>}); named {@code p-<id>@eid}, or {@code <member_no>@eid} while a self link
 * exists. Links are attributes on the person user. None of these attributes is declared in the user profile,
 * so they are invisible in the admin and account consoles.
 */
public final class PersonUsers {

    private static final Logger log = Logger.getLogger(PersonUsers.class);

    private static final String ATTR_PNR_HMAC = "pnr_hmac";
    private static final String ATTR_LINK = "scoutid_link";
    private static final String ATTR_NOT_MEMBER = "scoutid_not_member";
    /** Realm attribute: HMAC key for pnr_hmac as {@code <kid>.<base64>}. Prototype: production belongs in a vault. */
    private static final String REALM_KEY = "scoutid.pnr.hmac.key";
    private static final String MEMBER_SUFFIX = "@scoutnet";

    private PersonUsers() {}

    /** D24: the username is derived from the self link, never the other way round. */
    public static String username(String userId, Link selfLink) {
        return (selfLink != null ? selfLink.memberNo() : "p-" + userId) + "@eid";
    }

    /**
     * Creates the realm's HMAC key if it has none. Called at startup for every realm and when a realm is created
     * ({@link EidPersonAuthenticatorFactory}), so it never runs concurrently with the first logins. The lazy call in
     * {@link #hmac} is only a fallback for a realm those two missed.
     */
    public static void ensureKey(RealmModel realm) {
        if (realm.getAttribute(REALM_KEY) != null) return;
        byte[] b = new byte[32];
        new SecureRandom().nextBytes(b);
        String kid = UUID.randomUUID().toString().substring(0, 8);
        realm.setAttribute(REALM_KEY, kid + "." + Base64.getEncoder().encodeToString(b));
    }

    /** {@code <kid>.<hex>}: the id of the key is stored with the value, so the key can be rotated later. */
    private static String hmac(RealmModel realm, String pnr12) {
        if (realm.getAttribute(REALM_KEY) == null) {
            log.warnf("Realm %s has no personnummer HMAC key yet: creating it on first use", realm.getName());
            ensureKey(realm);
        }
        String[] key = realm.getAttribute(REALM_KEY).split("\\.", 2);
        return key[0] + "." + Personnummer.hmac(pnr12, Base64.getDecoder().decode(key[1]));
    }

    public static boolean hasPersonnummer(RealmModel realm, UserModel person, String pnr12) {
        return hmac(realm, pnr12).equals(person.getFirstAttribute(ATTR_PNR_HMAC));
    }

    /** Finds the person user of a verified personnummer, or creates it (D23). Two e-IDs with the same number share it. */
    public static UserModel findOrCreate(KeycloakSession session, RealmModel realm, String pnr12) {
        String h = hmac(realm, pnr12);
        UserModel person = session.users().searchForUserByUserAttributeStream(realm, ATTR_PNR_HMAC, h).findFirst().orElse(null);
        if (person != null) return person;
        String id = UUID.randomUUID().toString();
        person = session.users().addUser(realm, id, username(id, null), true, false);
        person.setEnabled(true);
        person.setSingleAttribute(ATTR_PNR_HMAC, h);
        return person;
    }

    /** The person whose self link is this member, or null. Checked against the link data, not just the username. */
    public static UserModel findBySelfMember(KeycloakSession session, RealmModel realm, String memberNo) {
        UserModel person = session.users().getUserByUsername(realm, memberNo + "@eid");
        Link self = person == null ? null : selfLink(person);
        return self != null && self.memberNo().equals(memberNo) ? person : null;
    }

    public static String memberNo(UserModel member) {
        return member.getFirstAttribute("scoutnet_member_no");
    }

    /** The member account (<member_no>@scoutnet), or null if it was never created. */
    public static UserModel member(KeycloakSession session, RealmModel realm, String memberNo) {
        return session.users().getUserByUsername(realm, memberNo + MEMBER_SUFFIX);
    }

    /** Creates a member user for a Scoutnet-sourced link that has never logged in (no profile, no token yet). */
    public static UserModel ensureMember(KeycloakSession session, RealmModel realm, String memberNo, String first, String last, String email) {
        UserModel u = member(session, realm, memberNo);
        if (u != null) return u;
        u = session.users().addUser(realm, memberNo + MEMBER_SUFFIX);
        u.setEnabled(true);
        u.setFirstName(first);
        u.setLastName(last);
        u.setEmail(email);
        u.setSingleAttribute("scoutnet_member_no", memberNo);
        return u;
    }

    /** First and last name, or the username if there is none. */
    public static String displayName(UserModel u) {
        String name = ((u.getFirstName() == null ? "" : u.getFirstName()) + " " + (u.getLastName() == null ? "" : u.getLastName())).trim();
        return name.isEmpty() ? u.getUsername() : name;
    }

    public static void setName(UserModel person, String first, String last) {
        if (first != null) person.setFirstName(first);
        if (last != null) person.setLastName(last);
    }

    public static boolean isNotMember(UserModel person) {
        return "true".equals(person.getFirstAttribute(ATTR_NOT_MEMBER));
    }

    public static void setNotMember(UserModel person, boolean notMember) {
        if (notMember) person.setSingleAttribute(ATTR_NOT_MEMBER, "true");
        else person.removeAttribute(ATTR_NOT_MEMBER);
    }

    public static List<Link> links(UserModel person) {
        return person.getAttributeStream(ATTR_LINK).map(Link::decode).filter(l -> l != null).toList();
    }

    /** A link as the theme's linked accounts pages show it ({@code LinkedAccount} in multiAccount.ts). */
    public static Map<String, Object> linkView(KeycloakSession session, RealmModel realm, Link link) {
        UserModel member = member(session, realm, link.memberNo());
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", link.memberNo());
        m.put("displayName", member == null ? link.memberNo() : displayName(member));
        m.put("memberNo", link.memberNo());
        m.put("type", link.type().name().toLowerCase(Locale.ROOT));
        m.put("source", link.source().name().toLowerCase(Locale.ROOT));
        m.put("linkedAt", link.created().toString());
        return m;
    }

    public static Link link(UserModel person, String memberNo) {
        return links(person).stream().filter(l -> l.memberNo().equals(memberNo)).findFirst().orElse(null);
    }

    public static Link selfLink(UserModel person) {
        return links(person).stream().filter(l -> l.type() == Link.Type.SELF).findFirst().orElse(null);
    }

    public static void addLink(KeycloakSession session, RealmModel realm, UserModel person, Link.Type type, String memberNo, Link.Source source) {
        List<Link> links = new ArrayList<>(links(person));
        links.removeIf(l -> l.memberNo().equals(memberNo));
        links.add(new Link(type, memberNo, source, Instant.now()));
        saveLinks(session, realm, person, links, "link added");
        Audit.log(session, realm, person.getId(), "link_created", "member_no", memberNo, "link_type", type.name().toLowerCase(),
            "link_source", source.name().toLowerCase(), "acted_by", "person");
    }

    public static void removeLink(KeycloakSession session, RealmModel realm, UserModel person, Link link) {
        saveLinks(session, realm, person, links(person).stream().filter(l -> !l.memberNo().equals(link.memberNo())).toList(), "link removed");
        Audit.log(session, realm, person.getId(), "link_removed", "member_no", link.memberNo(), "link_type", link.type().name().toLowerCase(),
            "link_source", link.source().name().toLowerCase(), "acted_by", "person");
    }

    /** Writes the links and renames the person user if a self link appeared or disappeared (D24). */
    public static void saveLinks(KeycloakSession session, RealmModel realm, UserModel person, List<Link> links, String reason) {
        person.setAttribute(ATTR_LINK, links.stream().map(Link::encode).toList());
        Link self = links.stream().filter(l -> l.type() == Link.Type.SELF).findFirst().orElse(null);
        String from = person.getUsername();
        String to = username(person.getId(), self);
        if (from.equals(to)) return;
        try {
            person.setUsername(to);
            Audit.log(session, realm, person.getId(), "person_renamed", "from", from, "to", to, "reason", reason);
        } catch (ModelDuplicateException e) {
            log.warnf("Cannot rename person %s to %s: name taken", person.getId(), to);
        }
    }
}
