package se.scouterna.keycloak.chooser;

import jakarta.ws.rs.core.MultivaluedHashMap;
import jakarta.ws.rs.core.MultivaluedMap;
import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.AuthenticationProcessor;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.services.Urls;
import org.keycloak.sessions.AuthenticationSessionModel;
import se.scouterna.keycloak.ScoutnetAuthenticator;

import java.util.ArrayList;
import java.util.List;

/**
 * The Scoutnet password form of the "ScoutID login" flow ("Lägg till konto", first login, an expired account).
 *
 * Why a subclass: if the password step succeeds without an attached session, Keycloak looks up a user session with the id of
 * the root authentication session. In a browser that already has a session, the authorization endpoint gave the root
 * authentication session the id of the session in KEYCLOAK_IDENTITY, so Keycloak finds that session, sees another user and
 * fails with "different user already authenticated". We avoid it by opening the user session ourselves ({@link Sessions#create})
 * and attaching it before {@code success()}.
 *
 * An account that already has a live session on this device keeps it (one session per account) if the session is remembered
 * exactly when this login asks to be. Otherwise it gets a new one, and unticking "remember me" also ends the remembered
 * sessions, which would otherwise survive the browser.
 *
 * A new session gets the id of the root authentication session, because Keycloak's consent and required action steps look the
 * user session up by that id ({@link Sessions#create}).
 */
public class ScoutidPasswordAuthenticator extends ScoutnetAuthenticator {

    private static final Logger log = Logger.getLogger(ScoutidPasswordAuthenticator.class);

    private final DeviceCookieKeys keys;

    ScoutidPasswordAuthenticator(DeviceCookieKeys keys) {
        this.keys = keys;
    }

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        if (ready(context)) super.authenticate(context);
    }

    @Override
    public void action(AuthenticationFlowContext context) {
        if (ready(context)) super.action(context);
    }

    private boolean ready(AuthenticationFlowContext context) {
        if (keys.configured()) return true;
        log.errorf("%s is not set: nobody can log in", DeviceCookieKeys.ACTIVE);
        context.failure(AuthenticationFlowError.INTERNAL_ERROR);
        return false;
    }

    /**
     * Opened from the chooser ("Lägg till konto", an expired account): offers a way back (the theme's
     * {@code addAccountBackUrl} on login.ftl) and prefills the member number of the account to log in again.
     */
    @Override
    protected LoginFormsProvider loginForm(AuthenticationFlowContext context) {
        LoginFormsProvider form = super.loginForm(context);
        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        if ("true".equals(authSession.getAuthNote(AccountChooserAuthenticator.NOTE_FROM_CHOOSER))) {
            form.setAttribute("addAccountBackUrl", restartUrl(context));
        }
        String username = authSession.getAuthNote(AccountChooserAuthenticator.NOTE_PREFILL_USERNAME);
        if (username != null && !context.getHttpRequest().getDecodedFormParameters().containsKey("username")) {
            MultivaluedMap<String, String> prefill = new MultivaluedHashMap<>();
            prefill.putSingle("username", username);
            if ("true".equals(authSession.getAuthNote(AccountChooserAuthenticator.NOTE_PREFILL_REMEMBER))) {
                prefill.putSingle("rememberMe", "on");
            }
            form.setFormData(prefill);
        }
        return form;
    }

    /** Like {@code url.loginRestartFlowUrl}, but with skip_logout=true: the default restart would end the session in KEYCLOAK_IDENTITY. */
    private static String restartUrl(AuthenticationFlowContext context) {
        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        return Urls.realmLoginRestartPage(context.getUriInfo().getBaseUri(), context.getRealm().getName(), authSession.getClient().getClientId(),
            authSession.getTabId(), AuthenticationProcessor.getClientData(context.getSession(), authSession), true).toString();
    }

    @Override
    protected void onCredentialsAccepted(AuthenticationFlowContext context, UserModel user, boolean rememberMe) {
        KeycloakSession session = context.getSession();
        RealmModel realm = context.getRealm();
        AuthenticationSessionModel authSession = context.getAuthenticationSession();

        DeviceCookieStore store = new DeviceCookieStore(session, realm, keys);
        DeviceCookieData data = store.read();
        store.adoptIdentitySession(data);

        DeviceCookieData.Account known = data.account(user.getId());
        UserSessionModel us = null;
        List<String> forgotten = new ArrayList<>();
        if (known != null) {
            for (String id : known.sessionIds()) {
                UserSessionModel candidate = Sessions.live(session, realm, id);
                if (candidate == null) continue;
                if (candidate.isRememberMe() == rememberMe) us = candidate;
                else if (!rememberMe) forgotten.add(id);
            }
        }
        if (us == null) us = Sessions.create(session, realm, user, authSession, rememberMe);
        // After the new session, which so cannot get the id of one of these.
        for (String id : forgotten) {
            Sessions.end(session, realm, id);
            data.removeSession(user.getId(), id);
        }

        authSession.setAuthNote(ScoutidCookieProvider.NOTE_ATTACHED_SESSION, us.getId());
        context.attachUserSession(us);
        data.add(user.getId(), us.getId());
        data.bind(authSession.getClient().getClientId(), user.getId());
        store.write(data);
    }
}
