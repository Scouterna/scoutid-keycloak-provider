package se.scouterna.keycloak.person;

import org.jboss.logging.Logger;
import se.scouterna.keycloak.client.ScoutnetClient;
import se.scouterna.keycloak.client.dto.LinkedAccount;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.stream.Stream;

/** Scoutnet's link endpoint, authenticated with the service token in {@code SCOUTNET_LINK_SERVICE_TOKEN}. */
public class ScoutnetLinkSource implements LinkSource {

    private static final Logger log = Logger.getLogger(ScoutnetLinkSource.class);

    private final ScoutnetClient client = new ScoutnetClient();
    private final String serviceToken = System.getenv().getOrDefault("SCOUTNET_LINK_SERVICE_TOKEN", "");

    @Override
    public Optional<List<Found>> fetch(String pnr12, String correlationId) {
        if (serviceToken.isBlank()) {
            log.warnf("[%s] Scoutnet link sync is on, but SCOUTNET_LINK_SERVICE_TOKEN is empty: not asking", correlationId);
            return Optional.empty();
        }
        List<LinkedAccount> accounts = client.linkAccounts(serviceToken, pnr12, correlationId);
        if (accounts == null) return Optional.empty();
        return Optional.of(accounts.stream().flatMap(a -> {
            Link.Type type = relation(a.relation);
            if (type == null) {
                log.warnf("[%s] Ignoring Scoutnet link of member %d with unknown relation \"%s\"", correlationId, a.memberNo, a.relation);
                return Stream.empty();
            }
            return Stream.of(new Found(new Link(type, String.valueOf(a.memberNo), Link.Source.SCOUTNET, Instant.now()),
                a.firstName, a.lastName, a.email));
        }).toList());
    }

    /** Only the two values the endpoint defines; anything else is not a link (never defaults to guardian). */
    static Link.Type relation(String relation) {
        return "self".equals(relation) ? Link.Type.SELF : "guardian".equals(relation) ? Link.Type.GUARDIAN : null;
    }
}
