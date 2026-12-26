package se.scouterna.keycloak;

import org.jboss.logging.Logger;
import org.keycloak.models.RealmModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.UserModel;
import org.keycloak.models.utils.KeycloakModelUtils;
import se.scouterna.keycloak.client.ScoutnetClient;
import se.scouterna.keycloak.client.dto.AuthResponse;
import se.scouterna.keycloak.client.dto.AuthResult;
import se.scouterna.keycloak.client.dto.Profile;
import se.scouterna.keycloak.person.Personnummer;

/**
 * Logs in to Scoutnet with a username and password and finds or creates the member's Keycloak user
 * ({@code <member_no>@scoutnet}), syncing its profile and optionally storing a persistent token.
 * Shared by the password form and by the "connect yourself / connect a child" actions.
 */
public class ScoutnetAccountLogin {

    private static final Logger log = Logger.getLogger(ScoutnetAccountLogin.class);
    private static final String APP_NAME = "ScoutID";

    /** @param error null on success, else why it failed. */
    public record Result(UserModel user, AuthResult.AuthError error) {
        static Result failed(AuthResult.AuthError e) {
            return new Result(null, e);
        }
    }

    private final ScoutnetClient scoutnetClient = new ScoutnetClient();
    private final ScoutnetProfileSync profileSync = new ScoutnetProfileSync(scoutnetClient, new ScoutnetGroupManager());

    /** The username as shown in logs: a personnummer is cut to its birth date. */
    public static String logName(String username) {
        String pnr = Personnummer.normalize(username);
        return pnr != null ? pnr.substring(0, 8) + "****" : username;
    }

    /**
     * @param username    member number, email or personnummer (any form; a personnummer is normalised here)
     * @param persistent  request a persistent token (app_id) and store it on the user
     * @param deviceName  shown in Scoutnet next to the token
     */
    public Result login(KeycloakSession session, RealmModel realm, String username, String password,
                        boolean persistent, String deviceName, String correlationId) {
        String pnr = Personnummer.normalize(username);
        if (pnr != null) username = pnr;
        String logUsername = logName(username);
        String appId = persistent ? "scoutid-keycloak-" + realm.getName() : null;

        AuthResult authResult = scoutnetClient.authenticate(username, password, logUsername, appId, APP_NAME, persistent ? deviceName : null, correlationId);
        if (!authResult.isSuccess()) return Result.failed(authResult.getError());

        AuthResponse authResponse = authResult.getAuthResponse();
        if (authResponse.getToken() == null || authResponse.getToken().isEmpty()) return Result.failed(AuthResult.AuthError.SERVICE_UNAVAILABLE);

        ScoutnetProfileSync.FetchResult fetchResult = profileSync.fetchProfileAndRoles(authResponse.getToken(), correlationId);
        if (fetchResult == null) {
            log.errorf("[%s] Could not retrieve user profile from Scoutnet for user: %s", correlationId, logUsername);
            return Result.failed(AuthResult.AuthError.SERVICE_UNAVAILABLE);
        }
        Profile profile = fetchResult.getProfile();

        String keycloakUsername = profile.getMemberNo() + "@scoutnet";
        UserModel user = KeycloakModelUtils.findUserByNameOrEmail(session, realm, keycloakUsername);
        if (user == null) {
            // Migrate legacy username format scoutnet|<no> → <no>@scoutnet
            String legacyUsername = "scoutnet|" + profile.getMemberNo();
            UserModel legacyUser = KeycloakModelUtils.findUserByNameOrEmail(session, realm, legacyUsername);
            if (legacyUser != null) {
                log.infof("[%s] Migrating username from %s to %s", correlationId, legacyUsername, keycloakUsername);
                legacyUser.setUsername(keycloakUsername);
                user = legacyUser;
            } else {
                log.infof("[%s] First time login for Scoutnet user: %d. Creating new Keycloak user: %s.", correlationId, profile.getMemberNo(), keycloakUsername);
                user = session.users().addUser(realm, keycloakUsername);
                user.setEnabled(true);
            }
        }

        profileSync.syncUserProfile(session, realm, user, fetchResult, correlationId);
        if (persistent) {
            ScoutnetTokenCredentialProvider.storeToken(user, authResponse.getToken(), appId);
            log.debugf("[%s] Stored persistent Scoutnet token for user: %s", correlationId, keycloakUsername);
        }
        return new Result(user, null);
    }
}
