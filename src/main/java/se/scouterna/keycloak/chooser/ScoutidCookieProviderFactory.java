package se.scouterna.keycloak.chooser;

import org.keycloak.Config;
import org.keycloak.cookie.CookieProvider;
import org.keycloak.cookie.CookieProviderFactory;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;

/**
 * Replaces Keycloak's default cookie provider (higher {@link #order()}) with one that can hide
 * KEYCLOAK_IDENTITY / KEYCLOAK_SESSION from {@code AuthenticationManager.redirectAfterSuccessfulFlow}
 * while a multi-account login is finishing. See {@link ScoutidCookieProvider} for why this is
 * needed. Without the hide flag it behaves exactly like the default provider.
 */
public class ScoutidCookieProviderFactory implements CookieProviderFactory {

    public static final String ID = "scoutid";

    @Override
    public CookieProvider create(KeycloakSession session) {
        return new ScoutidCookieProvider(session);
    }

    @Override public String getId() { return ID; }
    @Override public int order() { return 100; }
    @Override public void init(Config.Scope config) {}
    @Override public void postInit(KeycloakSessionFactory factory) {}
    @Override public void close() {}
}
