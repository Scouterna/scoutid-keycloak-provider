package se.scouterna.keycloak.chooser;

import org.keycloak.Config;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.AuthenticatorFactory;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;

import java.util.List;

public class ScoutidPasswordAuthenticatorFactory implements AuthenticatorFactory {

    public static final String PROVIDER_ID = "scoutid-password-account";

    private DeviceCookieKeys keys;

    @Override public String getId() { return PROVIDER_ID; }
    @Override public String getDisplayType() { return "ScoutID Scoutnet Password (adds account to device)"; }
    @Override public String getReferenceCategory() { return "password"; }
    @Override public boolean isConfigurable() { return false; }
    @Override public boolean isUserSetupAllowed() { return false; }
    @Override public AuthenticationExecutionModel.Requirement[] getRequirementChoices() { return REQUIREMENT_CHOICES; }
    @Override public String getHelpText() { return "Scoutnet password login that opens a session of its own and lists the account in the device cookie."; }
    @Override public List<ProviderConfigProperty> getConfigProperties() { return List.of(); }
    @Override public Authenticator create(KeycloakSession session) { return new ScoutidPasswordAuthenticator(keys); }
    @Override public void init(Config.Scope config) { keys = DeviceCookieKeys.fromEnvironment(); }
    @Override public void postInit(KeycloakSessionFactory factory) {}
    @Override public void close() {}
}
