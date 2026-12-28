package se.scouterna.keycloak;

import org.junit.jupiter.api.Test;
import org.keycloak.credential.CredentialModel;
import org.keycloak.models.RealmModel;
import org.keycloak.models.SubjectCredentialManager;
import org.keycloak.models.UserModel;
import se.scouterna.keycloak.ScoutnetProfileSync.StoredKeyFetch;
import se.scouterna.keycloak.ScoutnetProfileSync.StoredKeyFetch.Status;

import java.lang.reflect.Proxy;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class ScoutnetTokenStoreTest {

    private static final String TOKEN = "fixture-token";
    private static final ScoutnetTokenStore STORE = store(Map.of(TokenCipher.ACTIVE, TokenCipherTest.KEY));
    private static final ScoutnetTokenStore ROTATED = store(Map.of(TokenCipher.ACTIVE, TokenCipherTest.OTHER_KEY,
        TokenCipher.PREVIOUS, TokenCipherTest.KEY));
    private static final ScoutnetTokenStore NO_KEY = store(Map.of(TokenCipher.ACTIVE, ""));

    private final RealmModel realm = realm("realm-a");
    private final User user = new User("user-1");

    @Test
    void storesOnlyTheEncryptedToken() {
        assertTrue(STORE.store(realm, user.model, TOKEN));
        assertTrue(user.secret().startsWith("v1."));
        assertFalse(user.secret().contains(TOKEN));
        assertEquals(TOKEN, STORE.read(realm, user.model).token());
    }

    @Test
    void storingReplacesTheToken() {
        STORE.store(realm, user.model, TOKEN);
        STORE.store(realm, user.model, "newer");
        assertEquals(1, user.credentials.size());
        assertEquals("newer", STORE.read(realm, user.model).token());
    }

    @Test
    void aValueOfAnotherUserRealmOrKeyIsNoToken() {
        STORE.store(realm, user.model, TOKEN);
        User other = new User("user-2");
        other.put(user.secret());
        assertNull(STORE.read(realm, other.model));
        assertNull(STORE.read(realm("realm-b"), user.model));
        assertNull(store(Map.of(TokenCipher.ACTIVE, TokenCipherTest.OTHER_KEY)).read(realm, user.model));
        assertEquals(1, user.credentials.size(), "kept: the key may come back");
    }

    @Test
    void clearTextIsReadOnceAndEncrypted() {
        String id = user.put(TOKEN);
        ScoutnetTokenStore.Stored stored = STORE.read(realm, user.model);
        assertEquals(TOKEN, stored.token());
        assertEquals(id, stored.credentialId());
        assertTrue(user.secret().startsWith("v1."));
        assertEquals(TOKEN, STORE.read(realm, user.model).token());
    }

    @Test
    void withoutAKeyNothingIsStoredOrUsed() {
        assertFalse(NO_KEY.store(realm, user.model, TOKEN));
        assertTrue(user.credentials.isEmpty());

        user.put(TOKEN);
        assertNull(NO_KEY.read(realm, user.model), "clear text is not used");
        assertEquals(TOKEN, user.secret());

        STORE.store(realm, user.model, TOKEN);
        String encrypted = user.secret();
        assertNull(NO_KEY.read(realm, user.model));
        assertFalse(NO_KEY.store(realm, user.model, "newer"));
        assertEquals(encrypted, user.secret());
    }

    @Test
    void aTokenOfThePreviousKeyMovesToTheActiveKeyWhenItWorks() {
        STORE.store(realm, user.model, TOKEN);
        String old = user.secret();
        ScoutnetTokenStore.Stored stored = ROTATED.read(realm, user.model);
        assertTrue(stored.previousKey());
        assertEquals(old, user.secret(), "not before it has been used");

        ROTATED.afterFetch(realm, user.model, stored, fetch(Status.UNAVAILABLE, null));
        assertEquals(old, user.secret());

        ROTATED.afterFetch(realm, user.model, stored, fetch(Status.FETCHED, null));
        assertNotEquals(old.split("\\.")[1], user.secret().split("\\.")[1]);
        assertFalse(ROTATED.read(realm, user.model).previousKey());
        assertEquals(TOKEN, ROTATED.read(realm, user.model).token());
    }

    @Test
    void reEncryptionDoesNotOverwriteATokenStoredMeanwhile() {
        STORE.store(realm, user.model, TOKEN);
        ScoutnetTokenStore.Stored stored = ROTATED.read(realm, user.model);
        ROTATED.store(realm, user.model, "newer");
        ROTATED.afterFetch(realm, user.model, stored, fetch(Status.FETCHED, null));
        assertEquals("newer", ROTATED.read(realm, user.model).token());
    }

    @Test
    void aRenewedTokenIsStored() {
        STORE.store(realm, user.model, TOKEN);
        for (Status status : new Status[] {Status.FETCHED, Status.UNAVAILABLE, Status.REJECTED}) {
            STORE.afterFetch(realm, user.model, STORE.read(realm, user.model), fetch(status, "renewed-" + status));
            assertEquals("renewed-" + status, STORE.read(realm, user.model).token());
        }
    }

    @Test
    void aRevokedTokenIsDeleted() {
        STORE.store(realm, user.model, TOKEN);
        STORE.afterFetch(realm, user.model, STORE.read(realm, user.model), fetch(Status.REVOKED, null));
        assertTrue(user.credentials.isEmpty());
    }

    @Test
    void anyOtherRefusalKeepsTheToken() {
        STORE.store(realm, user.model, TOKEN);
        String value = user.secret();
        // as for a 404 from a wrong SCOUTNET_BASE_URL
        STORE.afterFetch(realm, user.model, STORE.read(realm, user.model), fetch(Status.REJECTED, null));
        assertEquals(value, user.secret());
    }

    @Test
    void aRenewedTokenIsKeptWhenTheRestIsRefused() {
        STORE.store(realm, user.model, TOKEN);
        STORE.afterFetch(realm, user.model, STORE.read(realm, user.model), fetch(Status.REJECTED, "renewed"));
        assertEquals("renewed", STORE.read(realm, user.model).token());
    }

    @Test
    void aRevocationDoesNotDeleteATokenStoredMeanwhile() {
        STORE.store(realm, user.model, TOKEN);
        ScoutnetTokenStore.Stored refused = STORE.read(realm, user.model);
        STORE.store(realm, user.model, "newer");
        STORE.afterFetch(realm, user.model, refused, fetch(Status.REVOKED, null));
        assertEquals("newer", STORE.read(realm, user.model).token());
    }

    private static StoredKeyFetch fetch(Status status, String newToken) {
        return new StoredKeyFetch(status, null, newToken);
    }

    private static ScoutnetTokenStore store(Map<String, String> env) {
        return new ScoutnetTokenStore(new TokenCipher(env));
    }

    private static RealmModel realm(String id) {
        return (RealmModel) proxy(RealmModel.class, (method, args) -> switch (method) {
            case "getId" -> id;
            case "getName" -> "fixture";
            default -> throw new UnsupportedOperationException(method);
        });
    }

    private static Object proxy(Class<?> type, java.util.function.BiFunction<String, Object[], Object> calls) {
        return Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] {type}, (p, m, args) -> calls.apply(m.getName(), args));
    }

    /** A user with just a credential store, which keeps copies, as a database does. */
    private static final class User {
        final Map<String, CredentialModel> credentials = new LinkedHashMap<>();
        final UserModel model;
        private int ids;

        User(String id) {
            SubjectCredentialManager manager = (SubjectCredentialManager) proxy(SubjectCredentialManager.class, (method, args) -> switch (method) {
                case "getStoredCredentialsByTypeStream" -> credentials.values().stream()
                    .filter(c -> c.getType().equals(args[0])).map(User::copy);
                case "getStoredCredentialById" -> credentials.containsKey((String) args[0]) ? copy(credentials.get((String) args[0])) : null;
                case "createStoredCredential" -> add((CredentialModel) args[0]);
                case "removeStoredCredentialById" -> credentials.remove((String) args[0]) != null;
                case "updateStoredCredential" -> {
                    CredentialModel c = (CredentialModel) args[0];
                    assertNotNull(credentials.replace(c.getId(), copy(c)));
                    yield null;
                }
                default -> throw new UnsupportedOperationException(method);
            });
            this.model = (UserModel) proxy(UserModel.class, (method, args) -> switch (method) {
                case "getId" -> id;
                case "credentialManager" -> manager;
                default -> throw new UnsupportedOperationException(method);
            });
        }

        /** As an older version stored it, or as copied into the row. */
        String put(String secret) {
            CredentialModel c = new CredentialModel();
            c.setType(ScoutnetTokenCredentialProvider.CREDENTIAL_TYPE);
            c.setSecretData(secret);
            return add(c).getId();
        }

        String secret() {
            assertEquals(1, credentials.size());
            return credentials.values().iterator().next().getSecretData();
        }

        private CredentialModel add(CredentialModel c) {
            c.setId("credential-" + ++ids);
            credentials.put(c.getId(), copy(c));
            return c;
        }

        private static CredentialModel copy(CredentialModel c) {
            CredentialModel copy = new CredentialModel();
            copy.setId(c.getId());
            copy.setType(c.getType());
            copy.setSecretData(c.getSecretData());
            copy.setCredentialData(c.getCredentialData());
            return copy;
        }
    }
}
