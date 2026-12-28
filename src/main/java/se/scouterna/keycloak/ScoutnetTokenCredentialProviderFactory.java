package se.scouterna.keycloak;

import org.jboss.logging.Logger;
import org.keycloak.Config;
import org.keycloak.credential.CredentialProvider;
import org.keycloak.credential.CredentialProviderFactory;
import org.keycloak.models.KeycloakSession;

public class ScoutnetTokenCredentialProviderFactory implements CredentialProviderFactory<ScoutnetTokenCredentialProvider> {

    public static final String PROVIDER_ID = "scoutnet-token";
    private static final Logger log = Logger.getLogger(ScoutnetTokenCredentialProviderFactory.class);

    @Override
    public void init(Config.Scope config) {
        ScoutnetApp.fromEnvironment(); // refuses an invalid deployment name at startup
        if (!TokenCipher.fromEnvironment().configured()) {
            log.warnf("%s is not set (%d characters or more): no Scoutnet token is stored or used, so members type their "
                + "password again when their data is too old", TokenCipher.ACTIVE, EnvSecrets.MIN_LENGTH);
        }
    }

    @Override
    public CredentialProvider<? extends org.keycloak.credential.CredentialModel> create(KeycloakSession session) {
        return new ScoutnetTokenCredentialProvider(session);
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }
}
