package se.scouterna.keycloak.chooser;

import jakarta.ws.rs.core.MultivaluedHashMap;
import jakarta.ws.rs.core.MultivaluedMap;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationProcessor;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.models.utils.KeycloakModelUtils;
import org.keycloak.services.Urls;
import org.keycloak.services.managers.AuthenticationManager;
import org.keycloak.sessions.AuthenticationSessionModel;
import se.scouterna.keycloak.ScoutnetAuthenticator;

/**
 * The Scoutnet password form for the multi-account flows ("Lägg till konto" and first login).
 *
 * Why a subclass: when the password step succeeds without an attached session, Keycloak's
 * {@code AuthenticationProcessor.attachSession} looks up a user session with the id of the root
 * authentication session. In a browser that already has a session, the authorization endpoint
 * re-creates the root auth session with the id of the SSO session from KEYCLOAK_IDENTITY, so
 * Keycloak finds that session, sees a different user and fails with "different user already
 * authenticated" (Errors.DIFFERENT_USER_AUTHENTICATED). We avoid it by creating a brand new
 * user session ourselves, with a random id, and attaching it before success().
 *
 * If the same account is already in the device cookie with a live session, that session is
 * reused (one session per account), and its method is refreshed to "password".
 */
public class ScoutidPasswordAuthenticator extends ScoutnetAuthenticator {

    /**
     * Opened from the chooser ("Lägg till konto", or an account whose token died): offers a way back
     * (the theme's {@code addAccountBackUrl} on login.ftl) and prefills the account to renew.
     */
    @Override
    protected LoginFormsProvider loginForm(AuthenticationFlowContext context) {
        LoginFormsProvider form = super.loginForm(context);
        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        if ("true".equals(authSession.getAuthNote(AccountChooserAuthenticator.NOTE_FROM_CHOOSER))) {
            // Like url.loginRestartFlowUrl, but skip_logout=true: the default restart would end the session in
            // KEYCLOAK_IDENTITY. Restarting runs the flow again, which shows the chooser.
            form.setAttribute("addAccountBackUrl", Urls.realmLoginRestartPage(
                context.getUriInfo().getBaseUri(), context.getRealm().getName(), authSession.getClient().getClientId(),
                authSession.getTabId(), AuthenticationProcessor.getClientData(context.getSession(), authSession), true).toString());
        }
        String username = authSession.getAuthNote(AccountChooserAuthenticator.NOTE_RECONNECT_USERNAME);
        if (username != null) {
            MultivaluedMap<String, String> prefill = new MultivaluedHashMap<>();
            prefill.putSingle("username", username);
            form.setFormData(prefill);
        }
        return form;
    }

    @Override
    protected void onCredentialsAccepted(AuthenticationFlowContext context, UserModel user, boolean rememberMe) {
        KeycloakSession session = context.getSession();
        RealmModel realm = context.getRealm();
        AuthenticationSessionModel authSession = context.getAuthenticationSession();

        DeviceCookieStore store = new DeviceCookieStore(session, realm);
        DeviceCookieData data = store.read();

        UserSessionModel target = null;
        for (DeviceCookieData.Account a : data.accounts()) {
            UserSessionModel us = session.sessions().getUserSession(realm, a.sessionId());
            if (us != null && us.getUser() != null && us.getUser().getId().equals(user.getId())
                && AuthenticationManager.isSessionValid(realm, us)) {
                target = us;
                break;
            }
        }
        if (target == null) {
            UserSessionModel.SessionPersistenceState persistence = UserSessionModel.SessionPersistenceState.fromString(
                authSession.getClientNote(AuthenticationManager.USER_SESSION_PERSISTENT_STATE));
            target = session.sessions().createUserSession(
                KeycloakModelUtils.generateId(), realm, user, user.getUsername(),
                context.getConnection().getRemoteHost(), authSession.getProtocol(),
                rememberMe, null, null, persistence);
        }
        target.setNote(AccountChooserAuthenticator.NOTE_AUTH_METHOD, AuthMethod.PASSWORD.id());
        authSession.setAuthNote(ScoutidCookieProvider.NOTE_KEEP_SESSIONS, "true");
        context.attachUserSession(target);

        // Drop dead entries, then register this account and bind the website to it.
        data.accounts().removeIf(a -> {
            UserSessionModel us = session.sessions().getUserSession(realm, a.sessionId());
            return us == null || !AuthenticationManager.isSessionValid(realm, us);
        });
        data.addAccount(target.getId(), AuthMethod.PASSWORD);
        data.bind(authSession.getClient().getClientId(), target.getId());
        store.write(data);
    }
}
