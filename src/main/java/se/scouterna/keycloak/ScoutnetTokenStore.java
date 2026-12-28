package se.scouterna.keycloak;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.jboss.logging.Logger;
import org.keycloak.credential.CredentialModel;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;

import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

/**
 * The user's persistent Scoutnet token, a credential of type {@code scoutnet-token}. Its secret value is encrypted with
 * {@link TokenCipher} for this realm and user. Without a usable key no token is stored and stored ones are not used:
 * clear text is never written.
 */
public final class ScoutnetTokenStore {

    private static final Logger log = Logger.getLogger(ScoutnetTokenStore.class);
    private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();
    private static final long NO_KEY_WARNING_INTERVAL_MILLIS = 60_000;

    public static final ScoutnetTokenStore INSTANCE = new ScoutnetTokenStore(TokenCipher.fromEnvironment());

    private final TokenCipher cipher;
    private final AtomicLong nextNoKeyWarning = new AtomicLong();

    ScoutnetTokenStore(TokenCipher cipher) {
        this.cipher = cipher;
    }

    /** A stored token as read; {@code previousKey} when it is still encrypted with the previous key. */
    public record Stored(String token, String credentialId, boolean previousKey) {
        @Override
        public String toString() {
            return "Stored[credentialId=" + credentialId + ", previousKey=" + previousKey + "]";
        }
    }

    /** The {@code app_id} under which Scoutnet issues this realm's persistent tokens. */
    static String appId(RealmModel realm) {
        return "scoutid-keycloak-" + realm.getName();
    }

    /**
     * The user's token, or null if there is none that can be used. A token stored in clear text by an older version is
     * encrypted here.
     */
    public Stored read(RealmModel realm, UserModel user) {
        CredentialModel credential = user.credentialManager()
            .getStoredCredentialsByTypeStream(ScoutnetTokenCredentialProvider.CREDENTIAL_TYPE)
            .findFirst().orElse(null);
        if (credential == null || credential.getSecretData() == null) return null;
        if (!cipher.configured()) {
            warnNoKey("not using the stored token", user);
            return null;
        }
        String value = credential.getSecretData();
        if (!TokenCipher.isEncrypted(value)) {
            encrypt(realm, user, credential, value);
            log.infof("Encrypted the Scoutnet token stored in clear text (user id %s)", user.getId());
            return new Stored(value, credential.getId(), false);
        }
        TokenCipher.Decrypted decrypted = cipher.decrypt(value, context(realm, user));
        if (decrypted == null) {
            log.warnf("The stored Scoutnet token cannot be decrypted (unknown key, another realm or user, or altered), "
                + "treating it as missing (user id %s)", user.getId());
            return null;
        }
        return new Stored(decrypted.token(), credential.getId(), decrypted.previousKey());
    }

    /** Replaces the user's token. False if it was not stored, for want of a key. */
    public boolean store(RealmModel realm, UserModel user, String token) {
        if (!cipher.configured()) {
            warnNoKey("not storing the token", user);
            return false;
        }
        user.credentialManager().getStoredCredentialsByTypeStream(ScoutnetTokenCredentialProvider.CREDENTIAL_TYPE)
            .toList()
            .forEach(existing -> user.credentialManager().removeStoredCredentialById(existing.getId()));

        String credentialData;
        try {
            credentialData = OBJECT_MAPPER.writeValueAsString(Map.of("app_id", appId(realm)));
        } catch (Exception e) {
            credentialData = "{}";
        }

        CredentialModel credential = new CredentialModel();
        credential.setType(ScoutnetTokenCredentialProvider.CREDENTIAL_TYPE);
        credential.setSecretData(cipher.encrypt(token, context(realm, user)));
        credential.setCredentialData(credentialData);
        credential.setCreatedDate(System.currentTimeMillis());
        credential.setUserLabel("Scoutnet persistent token");
        user.credentialManager().createStoredCredential(credential);
        return true;
    }

    /** Whether {@link #afterFetch} has anything to write. */
    static boolean changesStored(Stored used, ScoutnetProfileSync.StoredKeyFetch fetch) {
        return fetch.newToken() != null
            || fetch.status() == ScoutnetProfileSync.StoredKeyFetch.Status.REVOKED
            || used.previousKey() && fetch.status() == ScoutnetProfileSync.StoredKeyFetch.Status.FETCHED;
    }

    /**
     * Updates the stored token after a fetch with {@code used}: a renewed one replaces it (whatever became of the rest of
     * the fetch), a revoked one is deleted, and one that just worked under the previous key is encrypted with the active
     * one. Any other refusal keeps it.
     */
    public void afterFetch(RealmModel realm, UserModel user, Stored used, ScoutnetProfileSync.StoredKeyFetch fetch) {
        if (!changesStored(used, fetch)) return;
        if (fetch.newToken() != null) {
            store(realm, user, fetch.newToken());
            log.debugf("Stored the renewed Scoutnet token (user id %s)", user.getId());
        } else if (fetch.status() == ScoutnetProfileSync.StoredKeyFetch.Status.REVOKED) {
            // By id: a token stored by a concurrent login or renewal is a new credential and stays.
            user.credentialManager().removeStoredCredentialById(used.credentialId());
            log.infof("Deleted the stored Scoutnet token, which Scoutnet has revoked (user id %s)", user.getId());
        } else {
            CredentialModel credential = user.credentialManager().getStoredCredentialById(used.credentialId());
            if (credential != null) encrypt(realm, user, credential, used.token());
        }
    }

    /** In place, so that a token stored concurrently is not overwritten. */
    private void encrypt(RealmModel realm, UserModel user, CredentialModel credential, String token) {
        credential.setSecretData(cipher.encrypt(token, context(realm, user)));
        user.credentialManager().updateStoredCredential(credential);
    }

    private static String[] context(RealmModel realm, UserModel user) {
        return new String[] {ScoutnetTokenCredentialProvider.CREDENTIAL_TYPE, realm.getId(), user.getId()};
    }

    private void warnNoKey(String what, UserModel user) {
        long now = System.currentTimeMillis();
        long next = nextNoKeyWarning.get();
        if (now >= next && nextNoKeyWarning.compareAndSet(next, now + NO_KEY_WARNING_INTERVAL_MILLIS)) {
            log.warnf("%s is not set: %s (user id %s; logged at most once a minute)", TokenCipher.ACTIVE, what, user.getId());
        }
    }
}
