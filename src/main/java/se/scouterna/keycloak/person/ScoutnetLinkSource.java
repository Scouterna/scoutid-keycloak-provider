package se.scouterna.keycloak.person;

import se.scouterna.keycloak.client.ScoutnetClient;
import se.scouterna.keycloak.client.dto.LinkedAccount;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

/** Scoutnet's link endpoint, authenticated with the service token in {@code SCOUTNET_LINK_SERVICE_TOKEN}. */
public class ScoutnetLinkSource implements LinkSource {

    private final ScoutnetClient client = new ScoutnetClient();
    private final String serviceToken = System.getenv().getOrDefault("SCOUTNET_LINK_SERVICE_TOKEN", "");

    @Override
    public Optional<List<Found>> fetch(String pnr12, String correlationId) {
        List<LinkedAccount> accounts = client.linkAccounts(serviceToken, pnr12, correlationId);
        if (accounts == null) return Optional.empty();
        return Optional.of(accounts.stream().map(a -> new Found(
            new Link("self".equals(a.relation) ? Link.Type.SELF : Link.Type.GUARDIAN, String.valueOf(a.memberNo), Link.Source.SCOUTNET, Instant.now()),
            a.firstName, a.lastName, a.email)).toList());
    }
}
