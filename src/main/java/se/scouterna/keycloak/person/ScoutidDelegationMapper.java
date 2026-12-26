package se.scouterna.keycloak.person;

import jakarta.ws.rs.core.Response;
import org.keycloak.OAuthErrorException;
import org.keycloak.models.ClientSessionContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.ProtocolMapperModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.protocol.oidc.mappers.AbstractOIDCProtocolMapper;
import org.keycloak.protocol.oidc.mappers.OIDCAccessTokenMapper;
import org.keycloak.protocol.oidc.mappers.OIDCAttributeMapperHelper;
import org.keycloak.protocol.oidc.mappers.OIDCIDTokenMapper;
import org.keycloak.protocol.oidc.mappers.TokenIntrospectionTokenMapper;
import org.keycloak.protocol.oidc.mappers.UserInfoTokenMapper;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.representations.IDToken;
import se.scouterna.keycloak.chooser.AuthMethod;
import org.keycloak.services.ErrorResponseException;
import se.scouterna.keycloak.chooser.SessionNotes;
import se.scouterna.keycloak.chooser.Sessions;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Token contract for services (D21, D33). Every token gets {@code scoutid_relation}: "guardian" if the session was opened
 * through a guardian link, else "self". Guardian tokens also get {@code act: {"sub": "<person user id>"}} (RFC 8693 4.1).
 * {@code sub} and all other claims describe the member account the session belongs to.
 *
 * It is also where "a linked session never outlives its person session or its link" is enforced for tokens: the mapper
 * runs for every token of the session, refresh included, and a linked session whose person session is gone (logout,
 * expiry, admin) or whose link was removed gets no token ({@code invalid_grant}, so a refresh fails), whatever idle
 * time the session has left. Cost: one session lookup per token of a linked session.
 */
public class ScoutidDelegationMapper extends AbstractOIDCProtocolMapper
    implements OIDCAccessTokenMapper, OIDCIDTokenMapper, UserInfoTokenMapper, TokenIntrospectionTokenMapper {

    public static final String PROVIDER_ID = "scoutid-delegation-mapper";

    @Override public String getId() { return PROVIDER_ID; }
    @Override public String getDisplayType() { return "ScoutID delegation (scoutid_relation, act)"; }
    @Override public String getHelpText() { return "Adds scoutid_relation to every token and act.sub to guardian sessions."; }
    @Override public String getProtocol() { return "openid-connect"; }
    @Override public String getDisplayCategory() { return TOKEN_MAPPER_CATEGORY; }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        List<ProviderConfigProperty> props = new ArrayList<>();
        OIDCAttributeMapperHelper.addIncludeInTokensConfig(props, ScoutidDelegationMapper.class);
        return props;
    }

    @Override
    protected void setClaim(IDToken token, ProtocolMapperModel mappingModel, UserSessionModel userSession,
                            KeycloakSession keycloakSession, ClientSessionContext clientSessionCtx) {
        AuthMethod method = AuthMethod.fromId(userSession.getNote(SessionNotes.AUTH_METHOD));
        if (method != null && method.isLinked()) {
            UserSessionModel person = Sessions.live(keycloakSession, keycloakSession.getContext().getRealm(), userSession.getNote(SessionNotes.PERSON_SESSION));
            if (!Sessions.holds(person, userSession)) {
                throw new ErrorResponseException(OAuthErrorException.INVALID_GRANT, "Session not active", Response.Status.BAD_REQUEST);
            }
        }
        boolean guardian = method == AuthMethod.LINK_GUARDIAN;
        token.getOtherClaims().put("scoutid_relation", guardian ? "guardian" : "self");
        String person = userSession.getNote(SessionNotes.DELEGATED_BY);
        if (guardian && person != null) token.getOtherClaims().put("act", Map.of("sub", person));
    }
}
