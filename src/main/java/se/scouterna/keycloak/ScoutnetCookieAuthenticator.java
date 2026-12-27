package se.scouterna.keycloak;

import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.Authenticator;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.protocol.LoginProtocol;
import org.keycloak.services.managers.AuthenticationManager;
import org.keycloak.services.messages.Messages;
import org.keycloak.sessions.AuthenticationSessionModel;
import se.scouterna.keycloak.client.ScoutnetClient;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.Map;
import java.util.UUID;

/**
 * Authenticator that validates the Keycloak SSO cookie and, if valid,
 * uses the stored persistent Scoutnet token to fetch fresh profile data.
 *
 * No fetch happens while the data is fresh enough: younger than both the flow's fetch
 * interval (default 60 min) and the client's freshness ({@link DataFreshness}). After
 * that, a fresh fetch is performed and the profile is synced if the hash has changed.
 * If Scoutnet does not answer, the stored data is kept and the login succeeds, unless the data
 * is past the hard cap of the client's class.
 *
 * A request that demands a new authentication (prompt=login, max_age, SAML ForceAuthn, a
 * kc_action that needs a recent login) never reuses the cookie.
 *
 * Without a usable cookie or token (never stored, or rejected by Scoutnet), it falls
 * through to the password authenticator via context.attempted().
 */
public class ScoutnetCookieAuthenticator implements Authenticator {

    private static final Logger log = Logger.getLogger(ScoutnetCookieAuthenticator.class);

    private final ScoutnetClient scoutnetClient;
    private final ScoutnetProfileSync profileSync;

    public ScoutnetCookieAuthenticator() {
        this.scoutnetClient = new ScoutnetClient();
        this.profileSync = new ScoutnetProfileSync(scoutnetClient, new ScoutnetGroupManager());
    }

    /**
     * Whether this request demands a new authentication even though the session is valid, as
     * decided by the protocol (Keycloak's own cookie authenticator asks the same). If so, the
     * password form that follows says why.
     */
    public static boolean requireReauthentication(AuthenticationFlowContext context, UserSessionModel userSession) {
        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        LoginProtocol protocol = context.getSession().getProvider(LoginProtocol.class, authSession.getProtocol());
        if (!protocol.requireReauthentication(userSession, authSession)) return false;
        authSession.setAuthNote(AuthenticationManager.FORCED_REAUTHENTICATION, "true");
        context.setForwardedInfoMessage(Messages.REAUTHENTICATE);
        return true;
    }

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        // Step 1: Validate SSO cookie
        AuthenticationManager.AuthResult authResult = AuthenticationManager.authenticateIdentityCookie(
            context.getSession(), context.getRealm(), true);

        if (authResult == null) {
            context.attempted();
            return;
        }

        UserModel user = authResult.user();
        if (user == null) {
            context.attempted();
            return;
        }

        if (requireReauthentication(context, authResult.session())) {
            context.attempted();
            return;
        }

        String correlationId = UUID.randomUUID().toString().substring(0, 8);
        boolean isRememberMe = authResult.session().isRememberMe();
        if (!refreshProfileIfNeeded(context, user, isRememberMe, correlationId)) {
            context.attempted();
            return;
        }

        // Single sign-on, not a new authentication: Keycloak keeps the session's AUTH_TIME, which max_age is measured from.
        context.getAuthenticationSession().setAuthNote(AuthenticationManager.SSO_AUTH, user.getId());
        context.setUser(user);
        context.attachUserSession(authResult.session());
        log.debugf("[%s] Cookie-based re-auth successful for user: %s (rememberMe=%s)", correlationId, user.getUsername(), isRememberMe);
        context.success();
    }

    /**
     * Throttled Scoutnet profile re-fetch for a user whose Keycloak session is being reused (also after an identity
     * provider login). Shared with the multi-account chooser, which attaches sessions chosen from the device cookie
     * instead of the one in KEYCLOAK_IDENTITY.
     *
     * @return true if the data is fresh enough or was refreshed, or Scoutnet does not answer and the stored data is
     *         within the cap; false if a fetch was due but there is no stored token, Scoutnet refused, or the data is
     *         past the cap, so the caller must ask for the password.
     */
    public boolean refreshProfileIfNeeded(AuthenticationFlowContext context, UserModel user, boolean isRememberMe, String correlationId) {
        log.debugf("[%s] SSO session valid for user: %s (rememberMe=%s)", correlationId, user.getUsername(), isRememberMe);

        // Migrate legacy username format scoutnet|<no> → <no>@scoutnet
        String currentUsername = user.getUsername();
        if (needsUsernameMigration(currentUsername)) {
            String newUsername = migrateUsername(currentUsername);
            log.infof("[%s] Migrating username from %s to %s", correlationId, currentUsername, newUsername);
            user.setUsername(newUsername);
        }

        // Step 2: Is the data fresh enough for this client? The flow's interval can only tighten it.
        int fetchIntervalMinutes = Math.min(getFetchIntervalMinutes(context), DataFreshness.minutes(
            context.getRealm(), context.getAuthenticationSession().getClient()));
        String lastFetchStr = user.getFirstAttribute(ScoutnetProfileSync.LAST_FETCH_ATTRIBUTE);
        if (!ScoutnetProfileSync.isFetchNeeded(lastFetchStr, fetchIntervalMinutes)) {
            if (log.isDebugEnabled()) {
                long lastFetch = Long.parseLong(lastFetchStr);
                long elapsedSec = (System.currentTimeMillis() - lastFetch) / 1000;
                log.debugf("[%s] Scoutnet fetch skipped for user: %s (last fetch %ds ago, interval %dm, rememberMe=%s)",
                    correlationId, user.getUsername(), elapsedSec, fetchIntervalMinutes, isRememberMe);
            }
            return true;
        }

        if (log.isDebugEnabled()) {
            if (lastFetchStr != null) {
                long lastFetch = Long.parseLong(lastFetchStr);
                String lastFetchTime = DateTimeFormatter.ofPattern("HH:mm:ss").format(
                    Instant.ofEpochMilli(lastFetch).atZone(ZoneId.systemDefault()));
                long elapsedSec = (System.currentTimeMillis() - lastFetch) / 1000;
                log.debugf("[%s] Scoutnet fetch needed for user: %s (last fetch at %s, %ds ago, interval %dm, rememberMe=%s)",
                    correlationId, user.getUsername(), lastFetchTime, elapsedSec, fetchIntervalMinutes, isRememberMe);
            } else {
                log.debugf("[%s] Scoutnet fetch needed for user: %s (no previous fetch, rememberMe=%s)",
                    correlationId, user.getUsername(), isRememberMe);
            }
        }

        // Step 3: Retrieve stored persistent token
        String token = ScoutnetTokenCredentialProvider.getToken(user);
        if (token == null) {
            log.debugf("[%s] No stored Scoutnet token for user: %s, falling through to password auth", correlationId, user.getUsername());
            return false;
        }

        // Step 4: Fetch fresh profile with stored token
        ScoutnetProfileSync.StoredKeyFetch fetch = profileSync.fetchWithStoredKey(user.getId(), token, correlationId);
        if (fetch.newToken() != null) {
            String appId = "scoutid-keycloak-" + context.getRealm().getName();
            ScoutnetTokenCredentialProvider.storeToken(user, fetch.newToken(), appId);
            log.debugf("[%s] Token refreshed and stored for user: %s", correlationId, user.getUsername());
        }

        switch (fetch.status()) {
            case REJECTED -> {
                log.infof("[%s] Token invalid and refresh failed for user: %s, falling through to password auth", correlationId, user.getUsername());
                return false;
            }
            // Step 5: Sync profile data (skips if hash unchanged) and update fetch timestamp
            case FETCHED -> {
                profileSync.syncUserProfile(context.getSession(), context.getRealm(), user, fetch.result(), correlationId);
                ScoutnetProfileSync.recordFetch(user);
            }
            case UNAVAILABLE -> {
                if (!DataFreshness.usableWithoutScoutnet(context.getRealm(),
                        context.getAuthenticationSession().getClient(), lastFetchStr)) {
                    log.warnf("[%s] Scoutnet unavailable and the stored data is too old for this client, user: %s", correlationId, user.getUsername());
                    return false;
                }
                log.warnf("[%s] Scoutnet unavailable, keeping the stored data of user: %s", correlationId, user.getUsername());
            }
        }

        return true;
    }

    private int getFetchIntervalMinutes(AuthenticationFlowContext context) {
        AuthenticatorConfigModel config = context.getAuthenticatorConfig();
        if (config != null) {
            Map<String, String> configMap = config.getConfig();
            if (configMap != null) {
                String value = configMap.get(ScoutnetCookieAuthenticatorFactory.CONFIG_FETCH_INTERVAL);
                if (value != null) {
                    try {
                        return Math.max(0, Integer.parseInt(value.trim()));
                    } catch (NumberFormatException e) {
                        // fall through to default
                    }
                }
            }
        }
        return ScoutnetCookieAuthenticatorFactory.DEFAULT_FETCH_INTERVAL_MINUTES;
    }

    boolean needsUsernameMigration(String username) {
        return username != null && username.startsWith("scoutnet|");
    }

    String migrateUsername(String legacyUsername) {
        return legacyUsername.substring("scoutnet|".length()) + "@scoutnet";
    }

    @Override
    public void action(AuthenticationFlowContext context) {
        context.attempted();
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
