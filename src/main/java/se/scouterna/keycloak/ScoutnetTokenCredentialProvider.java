package se.scouterna.keycloak;

import org.keycloak.credential.CredentialModel;
import org.keycloak.credential.CredentialProvider;
import org.keycloak.credential.CredentialTypeMetadata;
import org.keycloak.credential.CredentialTypeMetadataContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;

/**
 * Credential type of the persistent Scoutnet API token. Keycloak does not encrypt credentials; the provider encrypts the
 * value itself, see {@link ScoutnetTokenStore}.
 */
public class ScoutnetTokenCredentialProvider implements CredentialProvider<CredentialModel> {

    public static final String CREDENTIAL_TYPE = "scoutnet-token";

    private final KeycloakSession session;

    public ScoutnetTokenCredentialProvider(KeycloakSession session) {
        this.session = session;
    }

    @Override
    public String getType() {
        return CREDENTIAL_TYPE;
    }

    @Override
    public CredentialModel createCredential(RealmModel realm, UserModel user, CredentialModel credentialModel) {
        credentialModel.setType(CREDENTIAL_TYPE);
        return user.credentialManager().createStoredCredential(credentialModel);
    }

    @Override
    public boolean deleteCredential(RealmModel realm, UserModel user, String credentialId) {
        return user.credentialManager().removeStoredCredentialById(credentialId);
    }

    @Override
    public CredentialModel getCredentialFromModel(CredentialModel model) {
        return model;
    }

    @Override
    public CredentialTypeMetadata getCredentialTypeMetadata(CredentialTypeMetadataContext metadataContext) {
        return CredentialTypeMetadata.builder()
            .type(CREDENTIAL_TYPE)
            .category(CredentialTypeMetadata.Category.BASIC_AUTHENTICATION)
            .displayName("Scoutnet Token")
            .removeable(true)
            .build(session);
    }
}
