package se.scouterna.keycloak.person;

import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;

import se.scouterna.keycloak.chooser.Sessions;

import java.util.List;

/** Applies a {@link LinkSource} answer to a person at e-ID login: the stored Scoutnet links are only a cache (D14). */
public final class LinkSync {

    private LinkSync() {}

    /** @return the links that are new for this person (empty if nothing changed or the source could not answer). */
    public static List<Link> run(KeycloakSession session, RealmModel realm, UserModel person, String pnr12, LinkSource source, String correlationId) {
        List<LinkSource.Found> found = source.fetch(pnr12, correlationId).orElse(null);
        if (found == null) return List.of();
        for (LinkSource.Found f : found) {
            PersonUsers.ensureMember(session, realm, f.link().memberNo(), f.firstName(), f.lastName(), f.email());
        }
        Link.Merge merge = Link.merge(PersonUsers.links(person), found.stream().map(LinkSource.Found::link).toList());
        PersonUsers.saveLinks(session, realm, person, merge.links(), "scoutnet sync");
        // A link that is gone, or now of another type, takes the sessions opened through it with it.
        for (Link old : merge.removed()) {
            Sessions.endLinked(session, realm, person, old.memberNo());
        }
        if (!merge.added().isEmpty() || !merge.removed().isEmpty()) {
            Audit.log(session, realm, person.getId(), "link_sync", "added", String.valueOf(merge.added().size()),
                "removed", String.valueOf(merge.removed().size()), "link_source", "scoutnet");
        }
        return merge.added();
    }
}
