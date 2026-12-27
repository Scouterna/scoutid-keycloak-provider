package se.scouterna.keycloak.resource;

import org.keycloak.Config;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.services.resource.RealmResourceProvider;
import org.keycloak.services.resource.RealmResourceProviderFactory;
import se.scouterna.keycloak.chooser.DeviceCookieKeys;

import java.util.Map;

/**
 * Publishes {@link ScoutidResource}. The release version is what the image sets in {@value #ENV} from the release tag
 * ("unknown" if it is not set).
 */
public class ScoutidResourceProviderFactory implements RealmResourceProviderFactory {

    public static final String ID = "scoutid";
    public static final String ENV = "SCOUTID_VERSION";

    private String version;
    private DeviceCookieKeys keys;

    static String versionFrom(Map<String, String> env) {
        String v = env.get(ENV);
        return v == null || v.isBlank() ? "unknown" : v.strip();
    }

    @Override
    public String getId() {
        return ID;
    }

    @Override
    public RealmResourceProvider create(KeycloakSession session) {
        return new RealmResourceProvider() {
            @Override
            public Object getResource() {
                return new ScoutidResource(session, version, keys);
            }

            @Override
            public void close() {}
        };
    }

    @Override
    public void init(Config.Scope config) {
        version = versionFrom(System.getenv());
        keys = DeviceCookieKeys.fromEnvironment();
    }

    @Override public void postInit(KeycloakSessionFactory factory) {}
    @Override public void close() {}
}
