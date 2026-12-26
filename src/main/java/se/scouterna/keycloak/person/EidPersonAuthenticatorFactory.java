package se.scouterna.keycloak.person;

import org.jboss.logging.Logger;
import org.keycloak.authentication.Authenticator;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.RealmModel;
import org.keycloak.models.utils.KeycloakModelUtils;

public class EidPersonAuthenticatorFactory extends ScoutidAuthenticatorFactory {

    public static final String PROVIDER_ID = "scoutid-eid-person";

    private static final Logger log = Logger.getLogger(EidPersonAuthenticatorFactory.class);

    @Override public String getId() { return PROVIDER_ID; }
    @Override public String getDisplayType() { return "ScoutID e-ID person"; }
    @Override public String getHelpText() { return "First broker login for e-ID providers: finds or creates the person user of the verified personnummer."; }
    @Override public Authenticator create(KeycloakSession session) { return new EidPersonAuthenticator(); }

    /** The personnummer HMAC key of every realm exists before the first login: now for existing realms, and when a realm is created. */
    @Override
    public void postInit(KeycloakSessionFactory factory) {
        try {
            KeycloakModelUtils.runJobInTransaction(factory, s -> s.realms().getRealmsStream().forEach(PersonUsers::ensureKey));
        } catch (RuntimeException e) {
            log.warn("Could not create the personnummer HMAC keys at startup; they are created on first use", e);
        }
        factory.register(event -> {
            if (event instanceof RealmModel.RealmPostCreateEvent created) PersonUsers.ensureKey(created.getCreatedRealm());
        });
    }
}
