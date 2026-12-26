package se.scouterna.keycloak.person;

import org.keycloak.authentication.authenticators.broker.util.SerializedBrokeredIdentityContext;
import org.keycloak.broker.oidc.OIDCIdentityProvider;
import org.keycloak.broker.provider.BrokeredIdentityContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.representations.JsonWebToken;
import org.keycloak.sessions.AuthenticationSessionModel;

/**
 * What an e-ID asserted about the person: the verified personnummer (normalised) and the name. It is read from
 * the brokered identity context that Keycloak keeps in the authentication session during the login, so the
 * clear personnummer lives exactly as long as the login and is never written anywhere else.
 */
record EidIdentity(String personnummer, String firstName, String lastName) {

    /** The claim every accepted e-ID provider must deliver (design doc, "e-ID provider options"). */
    private static final String CLAIM = "personnummer";

    /** @param noteKey auth note holding the serialized context: first-login or post-login flow. @return null if there is no valid personnummer. */
    static EidIdentity read(KeycloakSession session, AuthenticationSessionModel authSession, String noteKey) {
        SerializedBrokeredIdentityContext serialized = SerializedBrokeredIdentityContext.readFromAuthenticationSession(authSession, noteKey);
        if (serialized == null) return null;
        BrokeredIdentityContext ctx = serialized.deserialize(session, authSession);
        Object claim = ctx.getContextData().get(OIDCIdentityProvider.VALIDATED_ID_TOKEN) instanceof JsonWebToken t
            ? t.getOtherClaims().get(CLAIM) : null;
        String pnr = claim == null ? null : Personnummer.normalize(claim.toString());
        return pnr == null ? null : new EidIdentity(pnr, ctx.getFirstName(), ctx.getLastName());
    }
}
