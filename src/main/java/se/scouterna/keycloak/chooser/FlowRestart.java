package se.scouterna.keycloak.chooser;

import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationProcessor;
import org.keycloak.services.Urls;
import org.keycloak.sessions.AuthenticationSessionModel;

/** The URL that runs the browser flow again for the current login, keeping every session. */
public final class FlowRestart {

    private FlowRestart() {}

    /** Like {@code url.loginRestartFlowUrl}, but with skip_logout=true: the default restart would end the session in KEYCLOAK_IDENTITY. */
    public static String url(AuthenticationFlowContext context) {
        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        return Urls.realmLoginRestartPage(context.getUriInfo().getBaseUri(), context.getRealm().getName(), authSession.getClient().getClientId(),
            authSession.getTabId(), AuthenticationProcessor.getClientData(context.getSession(), authSession), true).toString();
    }
}
