package se.scouterna.keycloak;

import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.Authenticator;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.services.managers.AuthenticationManager;
import se.scouterna.keycloak.chooser.AuthMethod;
import se.scouterna.keycloak.chooser.SessionNotes;
import se.scouterna.keycloak.client.ScoutnetClient;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.Map;
import java.util.UUID;

/**
 * Legacy flow step (not used by the multi-account flows): validates the Keycloak SSO cookie and, if valid,
 * uses the stored persistent Scoutnet token to fetch fresh profile data.
 *
 * Fetches are throttled by a configurable interval (default 60 min).
 * Within the interval, cookie-based logins succeed immediately without
 * contacting Scoutnet. After the interval, a fresh fetch is performed
 * and the profile is synced if the hash has changed.
 *
 * If anything fails (no cookie, no token, token revoked, refresh failed),
 * it falls through to the password authenticator via context.attempted().
 *
 * It never accepts a guardian session: KEYCLOAK_IDENTITY must not turn a guardian's session for a child into a
 * silent login for a service that did not ask for guardian sessions. (ScoutidCookieProvider also keeps guardian
 * sessions out of that cookie; this is the second line.)
 */
public class ScoutnetCookieAuthenticator implements Authenticator {

    private static final Logger log = Logger.getLogger(ScoutnetCookieAuthenticator.class);
    static final String LAST_FETCH_ATTRIBUTE = "scoutnet_last_fetch";

    /** See {@link #refreshProfileIfNeeded}. */
    public enum Refresh { FRESH, REJECTED, UNAVAILABLE }

    private final ScoutnetClient scoutnetClient;
    private final ScoutnetProfileSync profileSync;

    public ScoutnetCookieAuthenticator() {
        this.scoutnetClient = new ScoutnetClient();
        this.profileSync = new ScoutnetProfileSync(scoutnetClient, new ScoutnetGroupManager());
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
        if (user == null || AuthMethod.LINK_GUARDIAN.id().equals(authResult.session().getNote(SessionNotes.AUTH_METHOD))) {
            context.attempted();
            return;
        }

        String correlationId = UUID.randomUUID().toString().substring(0, 8);
        boolean isRememberMe = authResult.session().isRememberMe();
        if (refreshProfileIfNeeded(context, user, isRememberMe, correlationId) == Refresh.REJECTED) {
            context.attempted();
            return;
        }

        context.setUser(user);
        context.attachUserSession(authResult.session());
        log.debugf("[%s] Cookie-based re-auth successful for user: %s (rememberMe=%s)", correlationId, user.getUsername(), isRememberMe);
        context.success();
    }

    /**
     * Throttled Scoutnet profile re-fetch for a user whose Keycloak session is being reused.
     * Shared with the multi-account chooser authenticator, which attaches sessions chosen from
     * the device cookie instead of the one in KEYCLOAK_IDENTITY.
     *
     * @return {@link Refresh#FRESH}: data is fresh enough or was refreshed. {@link Refresh#REJECTED}: a fetch was
     *         needed but there is no stored token, or Scoutnet refused it and the refresh; the caller asks for the
     *         password. {@link Refresh#UNAVAILABLE}: Scoutnet could not be reached (timeout, 5xx): says nothing about
     *         the token, so the caller keeps the session and uses the data it has.
     */
    public Refresh refreshProfileIfNeeded(AuthenticationFlowContext context, UserModel user, boolean isRememberMe, String correlationId) {
        log.debugf("[%s] SSO session valid for user: %s (rememberMe=%s)", correlationId, user.getUsername(), isRememberMe);

        // Migrate legacy username format scoutnet|<no> -> <no>@scoutnet
        String currentUsername = user.getUsername();
        if (needsUsernameMigration(currentUsername)) {
            String newUsername = migrateUsername(currentUsername);
            log.infof("[%s] Migrating username from %s to %s", correlationId, currentUsername, newUsername);
            user.setUsername(newUsername);
        }

        // Check if fetch is needed based on throttle interval
        int fetchIntervalMinutes = getFetchIntervalMinutes(context);
        String lastFetchStr = user.getFirstAttribute(LAST_FETCH_ATTRIBUTE);
        if (!isFetchNeeded(lastFetchStr, fetchIntervalMinutes)) {
            if (log.isDebugEnabled()) {
                long lastFetch = Long.parseLong(lastFetchStr);
                long elapsedSec = (System.currentTimeMillis() - lastFetch) / 1000;
                log.debugf("[%s] Scoutnet fetch skipped for user: %s (last fetch %ds ago, interval %dm, rememberMe=%s)",
                    correlationId, user.getUsername(), elapsedSec, fetchIntervalMinutes, isRememberMe);
            }
            return Refresh.FRESH;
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

        // Retrieve stored persistent token
        String token = ScoutnetTokenCredentialProvider.getToken(user);
        if (token == null) {
            log.debugf("[%s] No stored Scoutnet token for user: %s, falling through to password auth", correlationId, user.getUsername());
            return Refresh.REJECTED;
        }

        // Fetch fresh profile with stored token; if Scoutnet refuses it, try to refresh the token once
        ScoutnetProfileSync.Outcome fetched = profileSync.fetch(token, correlationId);
        if (fetched.result() == null && fetched.rejected()) {
            log.debugf("[%s] Stored token rejected for user: %s, attempting refresh", correlationId, user.getUsername());
            ScoutnetClient.Response refresh = scoutnetClient.refreshResponse(token, correlationId);
            String newToken = ScoutnetClient.newToken(refresh);
            if (newToken != null) {
                fetched = profileSync.fetch(newToken, correlationId);
                if (fetched.result() != null) {
                    ScoutnetTokenCredentialProvider.storeToken(user, newToken, "scoutid-keycloak-" + context.getRealm().getName());
                    log.debugf("[%s] Token refreshed and stored for user: %s", correlationId, user.getUsername());
                }
            } else if (!refresh.rejected()) {
                fetched = new ScoutnetProfileSync.Outcome(null, false);
            }
        }
        if (fetched.result() == null) {
            if (fetched.rejected()) {
                log.infof("[%s] Token invalid and refresh failed for user: %s", correlationId, user.getUsername());
                return Refresh.REJECTED;
            }
            log.warnf("[%s] Scoutnet unavailable for user: %s, keeping the session with the data it has", correlationId, user.getUsername());
            return Refresh.UNAVAILABLE;
        }

        // Sync profile data (skips the update if the hash is unchanged) and the fetch timestamp
        profileSync.syncUserProfile(context.getSession(), context.getRealm(), user, fetched.result(), correlationId);
        return Refresh.FRESH;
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

    boolean isFetchNeeded(String lastFetchStr, int intervalMinutes) {
        if (lastFetchStr == null) return true;

        try {
            long lastFetch = Long.parseLong(lastFetchStr);
            long elapsed = System.currentTimeMillis() - lastFetch;
            return elapsed >= intervalMinutes * 60_000L;
        } catch (NumberFormatException e) {
            return true;
        }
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
