package se.scouterna.keycloak.chooser;

import org.keycloak.cookie.CookieType;
import org.keycloak.cookie.DefaultCookieProvider;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.services.Urls;
import org.keycloak.services.managers.AuthenticationManager;
import org.keycloak.sessions.AuthenticationSessionModel;

/**
 * THE workaround that makes several concurrent accounts in one browser possible (design decision D30).
 *
 * Keycloak's {@code AuthenticationManager.redirectAfterSuccessfulFlow} (static, no hook) does, after every successful browser
 * login:
 * <pre>
 * if (!compareSessionIdWithSessionCookie(session, userSession.getId())) {
 *     AuthResult result = authenticateIdentityCookie(session, realm, false);
 *     if (result != null &amp;&amp; !result.session().getId().equals(userSession.getId()))
 *         session.sessions().removeUserSession(realm, result.session());
 * }
 * </pre>
 * It deletes the user session named by the KEYCLOAK_IDENTITY cookie of the request, whoever it belongs to. That is the
 * one-session-per-browser model: it would end the previously used account every time another account is added or chosen.
 * Both lookups read the request cookies through the {@code CookieProvider}, so while the authentication session carries
 * {@link #NOTE_ATTACHED_SESSION} this provider answers "no such cookie" for SESSION and the attached session's own identity for IDENTITY (see {@link #identityOf}). Everything else (writing the
 * new cookies, logout, every other cookie) is the default behaviour. Only our authenticators set the note, right before they
 * attach a session.
 *
 * Upgrade risk: this depends on Keycloak internals (the internal CookieProvider SPI, {@code DefaultCookieProvider}, and that
 * the removal above still goes through the cookie provider). The e2e test {@code test_multi_account.TwoAccounts.test_keycloak_keeps_other_sessions}
 * fails loudly when a Keycloak upgrade changes that. See docs/multi-account.md.
 */
public class ScoutidCookieProvider extends DefaultCookieProvider {

    /** Auth note: the id of the user session our authenticators attached to this login. */
    public static final String NOTE_ATTACHED_SESSION = "scoutid.attached.session";

    private final KeycloakSession session;
    /** The provider lives for one request; the token for the attached session is minted once, not at every cookie lookup. */
    private String identitySessionId;
    private String identityValue;

    public ScoutidCookieProvider(KeycloakSession session) {
        super(session);
        this.session = session;
    }

    @Override
    public String get(CookieType cookieType) {
        if (cookieType != CookieType.IDENTITY && cookieType != CookieType.SESSION) return super.get(cookieType);
        KeycloakContext ctx = session.getContext();
        AuthenticationSessionModel as = ctx.getAuthenticationSession();
        if (as == null) return startsChooserLogin(ctx) ? null : super.get(cookieType);
        String attached = as.getAuthNote(NOTE_ATTACHED_SESSION);
        if (attached == null) return super.get(cookieType);
        return cookieType == CookieType.IDENTITY ? identityOf(ctx, attached) : null;
    }

    /**
     * An identity cookie value for the attached session, in place of the browser's (some other account's, or none).
     * Keycloak's later steps of the same login (consent, required actions, the final redirect) look the session up through
     * this cookie, or else by the id of the root authentication session. With the attached session named here they find it
     * and neither create a second session nor see "a different user"; and because it is the very session being attached,
     * the final redirect has no other session to end.
     */
    private String identityOf(KeycloakContext ctx, String sessionId) {
        RealmModel realm = ctx.getRealm();
        if (sessionId.equals(identitySessionId)) return identityValue;
        UserSessionModel us = session.sessions().getUserSession(realm, sessionId);
        if (us == null) return null;
        String issuer = Urls.realmIssuer(ctx.getUri().getBaseUri(), realm.getName());
        identitySessionId = sessionId;
        identityValue = session.tokens().encode(AuthenticationManager.createIdentityToken(session, realm, us.getUser(), us, issuer));
        return identityValue;
    }

    /**
     * The authorization request of a client whose browser flow has the chooser. Keycloak gives the new root authentication session the id of
     * the session in KEYCLOAK_IDENTITY, and its consent and required action steps later look the user session up by that id.
     * With several accounts that session is some other account's, so for these clients the cookie is hidden here and the
     * root authentication session gets a fresh id, which the account's session takes when it is created
     * ({@link Sessions#create}).
     */
    private static boolean startsChooserLogin(KeycloakContext ctx) {
        String path = ctx.getUri().getPath();
        // SAML's endpoint also takes logout requests, which need the cookie: only a login request hides it
        boolean login = path.endsWith("/protocol/openid-connect/auth") || path.contains("/protocol/saml/clients/")
            || path.endsWith("/protocol/saml") && SamlRequests.authnRequest(ctx.getHttpRequest()).isPresent();
        return login && hasTopLevelChooser(ctx.getRealm(), ctx.getClient());
    }

    /**
     * True if the client's browser flow (its override, else the realm's) has the chooser as a direct step. Only that is
     * recognised here: a chooser nested in a subflow is not (the authenticator logs a warning).
     */
    static boolean hasTopLevelChooser(RealmModel realm, ClientModel client) {
        if (client == null || realm == null) return false;
        String flowId = client.getAuthenticationFlowBindingOverride("browser");
        if (flowId == null && realm.getBrowserFlow() != null) flowId = realm.getBrowserFlow().getId();
        return flowId != null
            && realm.getAuthenticationExecutionsStream(flowId).anyMatch(e -> AccountChooserAuthenticatorFactory.PROVIDER_ID.equals(e.getAuthenticator()));
    }
}
