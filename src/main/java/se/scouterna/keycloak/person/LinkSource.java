package se.scouterna.keycloak.person;

import java.util.List;
import java.util.Optional;

/**
 * Where links come from besides the user's own actions (D14). The only source today is Scoutnet's planned
 * link endpoint; manual links are created directly by the connect actions.
 */
public interface LinkSource {

    /** A link plus what the source knows about the member, enough to create the member user if it does not exist yet. */
    record Found(Link link, String firstName, String lastName, String email) {}

    /**
     * @param pnr12 a personnummer from an e-ID assertion of the current login, never anything else
     * @return the links, or empty if the source cannot answer (then the cached links stay)
     */
    Optional<List<Found>> fetch(String pnr12, String correlationId);
}
