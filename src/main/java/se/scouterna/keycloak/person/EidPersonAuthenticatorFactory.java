package se.scouterna.keycloak.person;

import org.keycloak.authentication.Authenticator;
import org.keycloak.models.KeycloakSession;

public class EidPersonAuthenticatorFactory extends ScoutidAuthenticatorFactory {

    public static final String PROVIDER_ID = "scoutid-eid-person";

    @Override public String getId() { return PROVIDER_ID; }
    @Override public String getDisplayType() { return "ScoutID e-ID person"; }
    @Override public String getHelpText() { return "First broker login for e-ID providers: finds or creates the person user of the verified personnummer."; }
    @Override public Authenticator create(KeycloakSession session) { return new EidPersonAuthenticator(); }
}
