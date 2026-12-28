package se.scouterna.keycloak;

import java.util.Map;
import java.util.regex.Pattern;

/**
 * How this deployment names itself to Scoutnet: the {@code app_id} a persistent token is issued under, and the
 * {@code app_name} the member sees. Scoutnet keeps one token per member and app id (and User-Agent), so deployments
 * that share an app id replace each other's stored tokens. Production leaves {@value #VARIABLE} unset; every other
 * deployment sets it.
 */
public record ScoutnetApp(String deployment) {

    public static final String VARIABLE = "SCOUTID_DEPLOYMENT_NAME";
    private static final Pattern VALID = Pattern.compile("[a-z0-9-]{1,20}");

    /** A value that is set but not a valid name is a mistake and is refused, which stops Keycloak from starting. */
    static ScoutnetApp from(Map<String, String> env) {
        String name = env.getOrDefault(VARIABLE, "");
        if (name.isBlank()) return new ScoutnetApp("");
        if (!VALID.matcher(name).matches()) {
            throw new IllegalStateException(VARIABLE + " must be 1 to 20 lowercase letters, digits or dashes");
        }
        return new ScoutnetApp(name);
    }

    public static ScoutnetApp fromEnvironment() {
        return from(System.getenv());
    }

    /** The {@code app_id} for the tokens of {@code subject}, such as a realm. */
    public String id(String subject) {
        return "scoutid-keycloak-" + (deployment.isEmpty() ? "" : deployment + "-") + subject;
    }

    public String name() {
        return deployment.isEmpty() ? "ScoutID" : "ScoutID (" + deployment + ")";
    }
}
