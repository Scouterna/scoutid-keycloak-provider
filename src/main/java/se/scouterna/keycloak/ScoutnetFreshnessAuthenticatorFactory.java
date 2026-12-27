package se.scouterna.keycloak;

import org.keycloak.Config;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.AuthenticatorFactory;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;

import java.util.List;

public class ScoutnetFreshnessAuthenticatorFactory implements AuthenticatorFactory {

    public static final String PROVIDER_ID = "scoutid-freshness-check";

    @Override public String getId() { return PROVIDER_ID; }
    @Override public String getDisplayType() { return "ScoutID Scoutnet data freshness (post login)"; }
    @Override public String getReferenceCategory() { return null; }
    @Override public boolean isConfigurable() { return false; }
    @Override public boolean isUserSetupAllowed() { return false; }
    @Override public AuthenticationExecutionModel.Requirement[] getRequirementChoices() { return REQUIREMENT_CHOICES; }
    @Override public String getHelpText() { return "Post login step of an identity provider: refreshes a member's Scoutnet data, and refuses the login if it is out of date."; }
    @Override public List<ProviderConfigProperty> getConfigProperties() { return List.of(); }
    @Override public Authenticator create(KeycloakSession session) { return new ScoutnetFreshnessAuthenticator(); }
    @Override public void init(Config.Scope config) {}
    @Override public void postInit(KeycloakSessionFactory factory) {}
    @Override public void close() {}
}
