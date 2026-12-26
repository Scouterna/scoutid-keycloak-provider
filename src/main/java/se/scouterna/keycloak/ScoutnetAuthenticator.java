package se.scouterna.keycloak;

import jakarta.ws.rs.core.MultivaluedMap;
import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.Authenticator;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import se.scouterna.keycloak.client.dto.AuthResult;

import java.util.UUID;

/**
 * Keycloak Authenticator that validates credentials against the Scoutnet API.
 * Requests a persistent token (via app_id) and stores it securely using Keycloak's credential store
 * (see {@link ScoutnetAccountLogin}).
 */
public class ScoutnetAuthenticator implements Authenticator {

    private static final Logger log = Logger.getLogger(ScoutnetAuthenticator.class);

    private final ScoutnetAccountLogin accountLogin = new ScoutnetAccountLogin();

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        MultivaluedMap<String, String> formData = context.getHttpRequest().getDecodedFormParameters();
        if (formData.containsKey("username") && formData.containsKey("password")) {
            // Credentials already present (e.g. direct grant / ROPC) — authenticate immediately.
            action(context);
        } else {
            log.debug("Displaying login form for Scoutnet authentication.");
            context.challenge(loginForm(context).createLoginUsernamePassword());
        }
    }

    @Override
    public void action(AuthenticationFlowContext context) {
        String correlationId = UUID.randomUUID().toString().substring(0, 8);
        log.debugf("[%s] Processing submitted login form for Scoutnet authentication.", correlationId);
        MultivaluedMap<String, String> formData = context.getHttpRequest().getDecodedFormParameters();
        String username = formData.getFirst("username");
        String password = formData.getFirst("password");

        if (username == null || username.trim().isEmpty() || password == null || password.isEmpty()) {
            failAuthentication(context, username, "Please provide both a username and a password.", correlationId);
            return;
        }

        // Request a persistent token only if "remember me" is checked and enabled
        boolean rememberMe = context.getRealm().isRememberMe() && "on".equals(formData.getFirst("rememberMe"));
        String logUsername = ScoutnetAccountLogin.logName(username);
        ScoutnetAccountLogin.Result result = accountLogin.login(context.getSession(), context.getRealm(), username, password,
            rememberMe, context.getUriInfo().getBaseUri().toString(), correlationId);
        if (result.error() != null) {
            String messageKey = result.error() == AuthResult.AuthError.INVALID_CREDENTIALS ? "invalidUserMessage" : "loginTimeout";
            failAuthentication(context, logUsername, messageKey, correlationId);
            return;
        }
        UserModel user = result.user();
        if (rememberMe) {
            context.getAuthenticationSession().setAuthNote("remember_me", "true");
        }

        context.setUser(user);
        context.getAuthenticationSession().removeAuthNote("username");
        log.infof("[%s] Authentication successful for user: %s (rememberMe=%s)", correlationId, user.getUsername(), rememberMe);
        onCredentialsAccepted(context, user, rememberMe);
        context.success();
    }

    /** The form builder for the password page; subclasses add page attributes. */
    protected LoginFormsProvider loginForm(AuthenticationFlowContext context) {
        return context.form();
    }

    /**
     * Hook called after Scoutnet accepted the credentials and the user is set on the context,
     * just before {@code context.success()}. Subclasses (multi-account login) use it to attach
     * a dedicated user session. Default: nothing, Keycloak creates/reuses the session itself.
     */
    protected void onCredentialsAccepted(AuthenticationFlowContext context, UserModel user, boolean rememberMe) {
    }

    private void failAuthentication(AuthenticationFlowContext context, String logUsername, String messageKey, String correlationId) {
        log.warnf("[%s] Authentication failed for user %s: %s", correlationId, logUsername, messageKey);
        context.getEvent().user(logUsername).error("invalid_grant");
        context.failureChallenge(AuthenticationFlowError.INVALID_CREDENTIALS,
            loginForm(context).setError(messageKey).createLoginUsernamePassword());
    }

    @Override
    public boolean requiresUser() { return false; }
    @Override
    public boolean configuredFor(KeycloakSession session, RealmModel realm, UserModel user) { return true; }
    @Override
    public void setRequiredActions(KeycloakSession session, RealmModel realm, UserModel user) {}
    @Override
    public void close() {}
}
