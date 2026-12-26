package se.scouterna.keycloak.person;

import org.keycloak.authentication.Authenticator;
import org.keycloak.models.KeycloakSession;
import org.keycloak.provider.ProviderConfigProperty;

import java.util.List;

public class EidLoginAuthenticatorFactory extends ScoutidAuthenticatorFactory {

    public static final String PROVIDER_ID = "scoutid-eid-login";
    public static final String CONFIG_SCOUTNET_LINKS = "scoutid.links.scoutnet";

    @Override public String getId() { return PROVIDER_ID; }
    @Override public String getDisplayType() { return "ScoutID e-ID login"; }
    @Override public boolean isConfigurable() { return true; }
    @Override public String getHelpText() {
        return "Post broker login for e-ID providers: opens the person session and restarts the flow so the account chooser offers the person's linked accounts.";
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        ProviderConfigProperty p = new ProviderConfigProperty();
        p.setName(CONFIG_SCOUTNET_LINKS);
        p.setLabel("Sync links from Scoutnet");
        p.setHelpText("Ask Scoutnet's link endpoint for the person's accounts at every e-ID login (the endpoint does not exist yet).");
        p.setType(ProviderConfigProperty.BOOLEAN_TYPE);
        p.setDefaultValue("false");
        return List.of(p);
    }

    @Override public Authenticator create(KeycloakSession session) { return new EidLoginAuthenticator(); }
}
