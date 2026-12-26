package se.scouterna.keycloak.person;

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
import se.scouterna.keycloak.chooser.SessionNotes;

import java.util.List;
import java.util.Map;

/**
 * Token contract for services (D21, D33). Every token gets {@code scoutid_relation}: "guardian" if the session was opened
 * through a guardian link, else "self". Guardian tokens also get {@code act: {"sub": "<person user id>"}} (RFC 8693 4.1).
 * {@code sub} and all other claims describe the member account the session belongs to.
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
        List<ProviderConfigProperty> props = new java.util.ArrayList<>();
        OIDCAttributeMapperHelper.addIncludeInTokensConfig(props, ScoutidDelegationMapper.class);
        return props;
    }

    @Override
    protected void setClaim(IDToken token, ProtocolMapperModel mappingModel, UserSessionModel userSession,
                            KeycloakSession keycloakSession, ClientSessionContext clientSessionCtx) {
        boolean guardian = AuthMethod.BANKID_GUARDIAN.id().equals(userSession.getNote(SessionNotes.AUTH_METHOD));
        token.getOtherClaims().put("scoutid_relation", guardian ? "guardian" : "self");
        String person = userSession.getNote(SessionNotes.DELEGATED_BY);
        if (guardian && person != null) token.getOtherClaims().put("act", Map.of("sub", person));
    }
}
