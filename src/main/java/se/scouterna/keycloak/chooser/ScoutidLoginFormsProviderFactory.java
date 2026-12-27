package se.scouterna.keycloak.chooser;

import org.keycloak.Config;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.forms.login.freemarker.FreeMarkerLoginFormsProviderFactory;
import org.keycloak.models.KeycloakSession;

/**
 * Replaces Keycloak's login forms provider (higher {@link #order()}) with {@link ScoutidLoginFormsProvider}, which only adds
 * attributes to the consent and logout confirmation pages. Every other page is rendered exactly as before.
 */
public class ScoutidLoginFormsProviderFactory extends FreeMarkerLoginFormsProviderFactory {

    private DeviceCookieKeys keys;

    @Override
    public void init(Config.Scope config) {
        super.init(config);
        keys = DeviceCookieKeys.fromEnvironment();
    }

    @Override public LoginFormsProvider create(KeycloakSession session) { return new ScoutidLoginFormsProvider(session, keys); }
    @Override public String getId() { return "scoutid"; }
    @Override public int order() { return 100; }
}
