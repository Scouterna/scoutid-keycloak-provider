package se.scouterna.keycloak.chooser;

import org.junit.jupiter.api.Test;
import org.keycloak.models.ClientModel;
import org.keycloak.models.ClientScopeModel;

import java.lang.reflect.Proxy;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class GuardianLoginTest {

    /** A client with these default scopes and these optional ones. */
    private static ClientModel client(Map<String, ClientScopeModel> defaults, Map<String, ClientScopeModel> optional) {
        return (ClientModel) Proxy.newProxyInstance(GuardianLoginTest.class.getClassLoader(), new Class<?>[] {ClientModel.class},
            (proxy, m, args) -> {
                if (!m.getName().equals("getClientScopes")) throw new UnsupportedOperationException(m.getName());
                return (boolean) args[0] ? defaults : optional;
            });
    }

    private static final Map<String, ClientScopeModel> GUARDIAN = Map.of(GuardianLogin.SCOPE,
        (ClientScopeModel) Proxy.newProxyInstance(GuardianLoginTest.class.getClassLoader(), new Class<?>[] {ClientScopeModel.class},
            (proxy, m, args) -> null));

    @Test
    void onlyAServiceWithTheDefaultScopeAllowsGuardianLogin() {
        assertTrue(GuardianLogin.allowed(client(GUARDIAN, Map.of())));
        assertFalse(GuardianLogin.allowed(client(Map.of(), Map.of())), "self only is the default");
        assertFalse(GuardianLogin.allowed(client(Map.of(), GUARDIAN)), "an optional scope is the website's choice");
    }
}
