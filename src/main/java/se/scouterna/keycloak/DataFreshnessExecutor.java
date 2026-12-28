package se.scouterna.keycloak;

import org.jboss.logging.Logger;
import org.keycloak.OAuthErrorException;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.models.utils.KeycloakModelUtils;
import org.keycloak.representations.RefreshToken;
import org.keycloak.representations.idm.ClientPolicyExecutorConfigurationRepresentation;
import org.keycloak.services.clientpolicy.ClientPolicyContext;
import org.keycloak.services.clientpolicy.ClientPolicyException;
import org.keycloak.services.clientpolicy.context.TokenExchangeRequestContext;
import org.keycloak.services.clientpolicy.context.TokenRefreshContext;
import org.keycloak.services.clientpolicy.executor.ClientPolicyExecutorProvider;
import org.keycloak.services.managers.AuthenticationManager;
import org.keycloak.util.TokenUtil;
import se.scouterna.keycloak.client.ScoutnetClient;

import java.util.UUID;
import java.util.function.Function;

/**
 * Keeps the data in refreshed tokens (refresh and offline tokens) as fresh as the client requires.
 * Logins and silent authentication are covered by {@link ScoutnetCookieAuthenticator}; this covers
 * the grants that never pass the login flow.
 *
 * <p>Runs as a client policy executor because Keycloak calls it before it loads the user for the
 * new tokens, and it can fail the request. All reads and writes happen in separate, committed
 * transactions, so that the request then loads the updated user.
 *
 * <p>Stale data is fetched with the user's stored Scoutnet key. If Scoutnet does not answer, the
 * token is issued from the stored data, as long as that is within the cap of the client's class
 * ({@link DataFreshness}). If Scoutnet refuses, there is no key, or the data is past the cap, the
 * refresh fails with {@code invalid_grant}.
 *
 * <p>Token exchange also issues tokens without a login. ScoutID does not use it, so it is refused.
 */
public class DataFreshnessExecutor implements ClientPolicyExecutorProvider<ClientPolicyExecutorConfigurationRepresentation> {

    private static final Logger log = Logger.getLogger(DataFreshnessExecutor.class);

    enum Result { FRESH, NO_KEY, REJECTED, UNAVAILABLE }

    // Per node: concurrent refreshes of one user share one fetch. UNAVAILABLE and REJECTED hold
    // for every waiter; otherwise each checks again against its own client's freshness.
    private static final SingleFlight<Result> FETCHES = new SingleFlight<>(
        result -> result == Result.UNAVAILABLE || result == Result.REJECTED,
        ScoutnetProfileSync.STORED_KEY_FETCH_LIMIT, Result.UNAVAILABLE);

    private final KeycloakSession session;

    DataFreshnessExecutor(KeycloakSession session) {
        this.session = session;
    }

    @Override
    public String getProviderId() {
        return DataFreshnessExecutorFactory.PROVIDER_ID;
    }

    @Override
    public void executeOnEvent(ClientPolicyContext context) throws ClientPolicyException {
        if (context instanceof TokenExchangeRequestContext) {
            throw new ClientPolicyException(OAuthErrorException.INVALID_REQUEST, "Token exchange is not supported by ScoutID");
        }
        if (!(context instanceof TokenRefreshContext refresh)) return;

        // Act only on a genuine, unexpired token of this client; Keycloak rejects all others itself.
        RefreshToken token = session.tokens().decode(refresh.getParams().getFirst("refresh_token"), RefreshToken.class);
        ClientModel client = refresh.getClient();
        if (token == null || !token.isActive() || !client.getClientId().equals(token.getIssuedFor())) return;

        int maxAge = DataFreshness.minutes(session.getContext().getRealm(), client);
        boolean offline = TokenUtil.TOKEN_TYPE_OFFLINE.equals(token.getType());
        String userId = inTransaction(sub -> staleUserId(sub, token.getSessionState(), offline, maxAge));
        if (userId == null) return;

        Result result = FETCHES.run(userId, () -> fetchIfStale(userId, maxAge));
        String refusal = switch (result) {
            case FRESH -> null;
            case NO_KEY -> "no Scoutnet key stored";
            case REJECTED -> "Scoutnet refused";
            case UNAVAILABLE -> inTransaction(sub -> usableWithoutScoutnet(sub, client.getId(), userId))
                ? null : "Scoutnet unavailable";
        };
        if (refusal != null) {
            log.infof("Refusing refresh for client %s: data too old and %s (user id %s)", client.getClientId(), refusal, userId);
            throw new ClientPolicyException(OAuthErrorException.INVALID_GRANT,
                "Scoutnet data is out of date, log in again");
        }
    }

    private static boolean usableWithoutScoutnet(KeycloakSession session, String clientId, String userId) {
        RealmModel realm = session.getContext().getRealm();
        UserModel user = session.users().getUserById(realm, userId);
        return user != null && DataFreshness.usableWithoutScoutnet(realm, realm.getClientById(clientId),
            user.getFirstAttribute(ScoutnetProfileSync.LAST_FETCH_ATTRIBUTE));
    }

    /** The session's user, if a member whose data is too old; else null. */
    private static String staleUserId(KeycloakSession session, String sessionId, boolean offline, int maxAge) {
        RealmModel realm = session.getContext().getRealm();
        if (sessionId == null) return null;
        UserSessionModel userSession = offline
            ? session.sessions().getOfflineUserSession(realm, sessionId)
            : session.sessions().getUserSession(realm, sessionId);
        // Dead sessions are refused by Keycloak; do not fetch for them.
        if (!AuthenticationManager.isSessionValid(realm, userSession)) return null;
        UserModel user = userSession.getUser();
        return user != null && isStaleMember(user, maxAge) ? user.getId() : null;
    }

    private static boolean isStaleMember(UserModel user, int maxAge) {
        return user.isEnabled()
            && user.getFirstAttribute("scoutnet_member_no") != null
            && ScoutnetProfileSync.isFetchNeeded(user.getFirstAttribute(ScoutnetProfileSync.LAST_FETCH_ATTRIBUTE), maxAge);
    }

    private Result fetchIfStale(String userId, int maxAge) {
        String correlationId = UUID.randomUUID().toString().substring(0, 8);
        try {
            // Read again: a fetch may have finished since the first look.
            Read read = inTransaction(sub -> {
                UserModel user = sub.users().getUserById(sub.getContext().getRealm(), userId);
                return user != null && isStaleMember(user, maxAge)
                    ? new Read(ScoutnetTokenStore.INSTANCE.read(sub.getContext().getRealm(), user)) : null;
            });
            if (read == null) return Result.FRESH;
            if (read.stored() == null) return Result.NO_KEY;

            ScoutnetProfileSync sync = new ScoutnetProfileSync(new ScoutnetClient(), new ScoutnetGroupManager());
            ScoutnetProfileSync.StoredKeyFetch fetch = sync.fetchWithStoredKey(userId, read.stored().token(), correlationId);
            // Committed on its own: a dead key is deleted even though the refresh is then refused.
            if (ScoutnetTokenStore.changesStored(read.stored(), fetch)) {
                boolean userGone = inTransaction(sub -> {
                    RealmModel realm = sub.getContext().getRealm();
                    UserModel user = sub.users().getUserById(realm, userId);
                    if (user == null) return true;
                    ScoutnetTokenStore.INSTANCE.afterFetch(realm, user, read.stored(), fetch);
                    return false;
                });
                // Deleted meanwhile: Keycloak refuses the refresh itself.
                if (userGone) return Result.FRESH;
            }
            return switch (fetch.status()) {
                case REJECTED, REVOKED -> Result.REJECTED;
                case UNAVAILABLE -> {
                    log.warnf("[%s] Scoutnet unavailable (user id %s)", correlationId, userId);
                    yield Result.UNAVAILABLE;
                }
                case FETCHED -> inTransaction(sub -> {
                    RealmModel realm = sub.getContext().getRealm();
                    UserModel user = sub.users().getUserById(realm, userId);
                    if (user == null) return Result.FRESH;
                    sync.syncUserProfile(sub, realm, user, fetch.result(), correlationId);
                    ScoutnetProfileSync.recordFetch(user);
                    return Result.FRESH;
                });
            };
        } catch (RuntimeException e) {
            log.errorf(e, "[%s] Could not update data from Scoutnet (user id %s)",
                correlationId, userId);
            return Result.UNAVAILABLE;
        }
    }

    /** Wraps the stored key, so that "nothing to do" and "no key" differ. */
    private record Read(ScoutnetTokenStore.Stored stored) {
    }

    private <T> T inTransaction(Function<KeycloakSession, T> task) {
        return KeycloakModelUtils.runJobInTransactionWithResult(session.getKeycloakSessionFactory(),
            session.getContext(), task::apply, "scoutid-data-freshness");
    }
}
