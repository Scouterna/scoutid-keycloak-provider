package se.scouterna.keycloak;

import jakarta.ws.rs.core.Response;
import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.Authenticator;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;

import java.util.UUID;

/**
 * The post login step of identity providers: a member who logs in through one gets no newer
 * data from it, so the data is refreshed from Scoutnet here, by the same rules as on cookie
 * re-authentication. Users without a Scoutnet member number pass.
 */
public class ScoutnetFreshnessAuthenticator implements Authenticator {

    private static final Logger log = Logger.getLogger(ScoutnetFreshnessAuthenticator.class);

    /** Message key of the error page; the chart has the texts. */
    static final String STALE_DATA_MESSAGE = "scoutidStaleData";

    private final ScoutnetCookieAuthenticator refresher = new ScoutnetCookieAuthenticator();

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        UserModel user = context.getUser();
        String correlationId = UUID.randomUUID().toString().substring(0, 8);
        if (user.getFirstAttribute("scoutnet_member_no") == null
                || refresher.refreshProfileIfNeeded(context, user, false, correlationId)) {
            context.success();
            return;
        }
        log.infof("[%s] Refusing identity provider login: Scoutnet data is out of date (user id %s)",
            correlationId, user.getId());
        context.getEvent().user(user).error("access_denied");
        context.failure(AuthenticationFlowError.ACCESS_DENIED,
            context.form().setError(STALE_DATA_MESSAGE).createErrorPage(Response.Status.UNAUTHORIZED));
    }

    @Override
    public void action(AuthenticationFlowContext context) {
        authenticate(context);
    }

    @Override
    public boolean requiresUser() { return true; }
    @Override
    public boolean configuredFor(KeycloakSession session, RealmModel realm, UserModel user) { return true; }
    @Override
    public void setRequiredActions(KeycloakSession session, RealmModel realm, UserModel user) {}
    @Override
    public void close() {}
}
