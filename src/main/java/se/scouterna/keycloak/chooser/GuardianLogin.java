package se.scouterna.keycloak.chooser;

import org.keycloak.models.ClientModel;

/**
 * The one per-service setting of guardian login: a website allows it by having the client scope {@value #SCOPE} as a default
 * scope. Without it the website is "self only". Default scopes only: an optional scope is picked by the website in each
 * request, and this is the administrator's decision.
 *
 * <p>A seam for phase 2: there are no guardian accounts yet, so nothing calls it.
 */
public final class GuardianLogin {

    public static final String SCOPE = "scoutid-guardian-login";

    private GuardianLogin() {}

    public static boolean allowed(ClientModel client) {
        return client.getClientScopes(true).containsKey(SCOPE);
    }
}
