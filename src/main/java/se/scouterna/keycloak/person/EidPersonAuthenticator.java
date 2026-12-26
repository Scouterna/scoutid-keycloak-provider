package se.scouterna.keycloak.person;

import jakarta.ws.rs.core.Response;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.authenticators.broker.AbstractIdpAuthenticator;
import org.keycloak.authentication.authenticators.broker.util.SerializedBrokeredIdentityContext;
import org.keycloak.broker.provider.BrokeredIdentityContext;
import org.keycloak.models.UserModel;
import org.keycloak.services.messages.Messages;

/**
 * First-broker-login step for e-ID providers (D13, D23): replaces Keycloak's "match by email / create user". Finds or
 * creates the person user of the verified personnummer; Keycloak then links this e-ID to it one-to-one.
 */
public class EidPersonAuthenticator extends AbstractIdpAuthenticator {

    @Override
    protected void authenticateImpl(AuthenticationFlowContext context, SerializedBrokeredIdentityContext serializedCtx, BrokeredIdentityContext brokerContext) {
        EidIdentity eid = EidIdentity.read(context.getSession(), context.getAuthenticationSession(), BROKERED_CONTEXT_NOTE);
        if (eid == null) {
            context.failureChallenge(AuthenticationFlowError.IDENTITY_PROVIDER_ERROR,
                context.form().setError(Messages.IDENTITY_PROVIDER_UNEXPECTED_ERROR).createErrorPage(Response.Status.BAD_REQUEST));
            return;
        }
        UserModel person = PersonUsers.findOrCreate(context.getSession(), context.getRealm(), eid.personnummer());
        // Keycloak stores the e-ID's username in the federated identity link: keep the personnummer out of it.
        serializedCtx.setBrokerUsername(person.getUsername());
        serializedCtx.saveToAuthenticationSession(context.getAuthenticationSession(), BROKERED_CONTEXT_NOTE);
        context.setUser(person);
        context.success();
    }

    @Override
    protected void actionImpl(AuthenticationFlowContext context, SerializedBrokeredIdentityContext serializedCtx, BrokeredIdentityContext brokerContext) {
        context.attempted();
    }

    @Override
    public boolean requiresUser() { return false; }

    @Override
    public boolean configuredFor(org.keycloak.models.KeycloakSession session, org.keycloak.models.RealmModel realm, UserModel user) { return true; }
}
