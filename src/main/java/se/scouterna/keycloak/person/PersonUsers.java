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
import java.util.List;
import java.util.UUID;

/**
 * Person users (D13, D23, D24): Keycloak users that stand for a verified personnummer, separate from member
 * accounts. Found by {@code pnr_hmac}; named {@code p-<id>@eid}, or {@code <member_no>@eid} while a self link
 * exists. Links are attributes on the person user. None of these attributes is declared in the user profile,
 * so they are invisible in the admin and account consoles.
 */
public final class PersonUsers {

    private static final Logger log = Logger.getLogger(PersonUsers.class);

    private static final String ATTR_PNR_HMAC = "pnr_hmac";
    private static final String ATTR_LINK = "scoutid_link";
    private static final String ATTR_NOT_MEMBER = "scoutid_not_member";
    /** Realm attribute: HMAC key for pnr_hmac, generated on first use. Prototype: production belongs in a vault. */
    private static final String REALM_KEY = "scoutid.pnr.hmac.key";
    private static final String MEMBER_SUFFIX = "@scoutnet";

    private PersonUsers() {}

    /** D24: the username is derived from the self link, never the other way round. */
    public static String username(String userId, Link selfLink) {
        return (selfLink != null ? selfLink.memberNo() : "p-" + userId) + "@eid";
    }

    private static String hmac(RealmModel realm, String pnr12) {
        String key = realm.getAttribute(REALM_KEY);
        if (key == null) {
            byte[] b = new byte[32];
            new SecureRandom().nextBytes(b);
            key = Base64.getEncoder().encodeToString(b);
            realm.setAttribute(REALM_KEY, key);
        }
        return Personnummer.hmac(pnr12, Base64.getDecoder().decode(key));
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

    public static UserModel findBySelfMember(KeycloakSession session, RealmModel realm, String memberNo) {
        return session.users().getUserByUsername(realm, memberNo + "@eid");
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
