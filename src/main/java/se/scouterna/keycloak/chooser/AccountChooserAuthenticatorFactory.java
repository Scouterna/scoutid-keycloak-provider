package se.scouterna.keycloak.chooser;

import org.keycloak.Config;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.AuthenticatorFactory;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;
import se.scouterna.keycloak.ScoutnetCookieAuthenticatorFactory;

import java.util.List;

public class AccountChooserAuthenticatorFactory implements AuthenticatorFactory {

    public static final String PROVIDER_ID = "scoutid-account-chooser";
    public static final String CONFIG_MODE = "scoutid.chooser.mode";

    @Override public String getId() { return PROVIDER_ID; }
    @Override public String getDisplayType() { return "ScoutID Account Chooser"; }
    @Override public String getReferenceCategory() { return "scoutid-chooser"; }
    @Override public boolean isConfigurable() { return true; }
    @Override public boolean isUserSetupAllowed() { return false; }
    @Override public AuthenticationExecutionModel.Requirement[] getRequirementChoices() { return REQUIREMENT_CHOICES; }

    @Override
    public String getHelpText() {
        return "Selects one of the accounts held in the ScoutID device cookie (one Keycloak session per account) "
             + "instead of trusting KEYCLOAK_IDENTITY. Handles prompt, login_hint and website bindings.";
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        ProviderConfigProperty mode = new ProviderConfigProperty();
        mode.setName(CONFIG_MODE);
        mode.setLabel("Login method");
        mode.setHelpText("self_only: only accounts logged in as themselves. account_chooser: every account in the browser.");
        mode.setType(ProviderConfigProperty.LIST_TYPE);
        mode.setOptions(List.of(ChooserMode.SELF_ONLY.id(), ChooserMode.ACCOUNT_CHOOSER.id()));
        mode.setDefaultValue(ChooserMode.SELF_ONLY.id());

        ProviderConfigProperty interval = new ProviderConfigProperty();
        interval.setName(ScoutnetCookieAuthenticatorFactory.CONFIG_FETCH_INTERVAL);
        interval.setLabel("Fetch interval (minutes)");
        interval.setHelpText("Minimum time between Scoutnet profile fetches per account (same semantics as the cookie authenticator).");
        interval.setType(ProviderConfigProperty.STRING_TYPE);
        interval.setDefaultValue(String.valueOf(ScoutnetCookieAuthenticatorFactory.DEFAULT_FETCH_INTERVAL_MINUTES));
        return List.of(mode, interval);
    }

    @Override public Authenticator create(KeycloakSession session) { return new AccountChooserAuthenticator(); }
    @Override public void init(Config.Scope config) {}
    @Override public void postInit(KeycloakSessionFactory factory) {}
    @Override public void close() {}
}
