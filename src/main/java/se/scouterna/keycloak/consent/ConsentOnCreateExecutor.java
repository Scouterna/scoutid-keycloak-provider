package se.scouterna.keycloak.consent;

import org.keycloak.representations.idm.ClientPolicyExecutorConfigurationRepresentation;
import org.keycloak.services.clientpolicy.ClientPolicyContext;
import org.keycloak.services.clientpolicy.ClientPolicyEvent;
import org.keycloak.services.clientpolicy.context.ClientCRUDContext;
import org.keycloak.services.clientpolicy.executor.ClientPolicyExecutorProvider;

/**
 * Switches "Consent required" on when a client is created, and at no other time: afterwards the
 * client's own switch is the only setting. Keycloak's {@code consent-required} executor cannot do
 * this, it also forces (or demands) consent on every update.
 */
public class ConsentOnCreateExecutor implements ClientPolicyExecutorProvider<ClientPolicyExecutorConfigurationRepresentation> {

    @Override
    public void executeOnEvent(ClientPolicyContext context) {
        if (context.getEvent() == ClientPolicyEvent.REGISTER && context instanceof ClientCRUDContext register) {
            register.getProposedClientRepresentation().setConsentRequired(true);
        }
    }

    @Override
    public String getProviderId() {
        return ConsentOnCreateExecutorFactory.PROVIDER_ID;
    }
}
