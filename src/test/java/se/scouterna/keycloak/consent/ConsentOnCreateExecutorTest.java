package se.scouterna.keycloak.consent;

import org.junit.jupiter.api.Test;
import org.keycloak.representations.idm.ClientRepresentation;
import org.keycloak.services.clientpolicy.ClientPolicyEvent;
import org.keycloak.services.clientpolicy.context.ClientCRUDContext;
import org.keycloak.services.clientpolicy.executor.ClientPolicyExecutorProviderFactory;

import java.util.ServiceLoader;

import static org.junit.jupiter.api.Assertions.*;

class ConsentOnCreateExecutorTest {

    private static Boolean consentAfter(ClientPolicyEvent event, Boolean requested) {
        ClientRepresentation client = new ClientRepresentation();
        client.setConsentRequired(requested);
        new ConsentOnCreateExecutor().executeOnEvent(new ClientCRUDContext() {
            @Override
            public ClientPolicyEvent getEvent() {
                return event;
            }

            @Override
            public ClientRepresentation getProposedClientRepresentation() {
                return client;
            }
        });
        return client.isConsentRequired();
    }

    @Test
    void aNewClientGetsConsentWhateverWasAskedFor() {
        assertTrue(consentAfter(ClientPolicyEvent.REGISTER, null));
        assertTrue(consentAfter(ClientPolicyEvent.REGISTER, false));
        assertTrue(consentAfter(ClientPolicyEvent.REGISTER, true));
    }

    @Test
    void everyOtherEventLeavesTheSwitchAlone() {
        for (ClientPolicyEvent event : ClientPolicyEvent.values()) {
            if (event != ClientPolicyEvent.REGISTER) {
                assertNull(consentAfter(event, null), event.name());
                assertFalse(consentAfter(event, false), event.name());
                assertTrue(consentAfter(event, true), event.name());
            }
        }
    }

    @Test
    void keycloakFindsTheExecutorByItsId() {
        assertTrue(ServiceLoader.load(ClientPolicyExecutorProviderFactory.class).stream()
                .anyMatch(p -> p.type() == ConsentOnCreateExecutorFactory.class));
        assertEquals("scoutid-consent-on-create", new ConsentOnCreateExecutor().getProviderId());
    }
}
