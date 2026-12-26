package se.scouterna.keycloak.chooser;

import org.keycloak.theme.ClasspathThemeResourceProviderFactory;

/**
 * Serves the plain fallback templates in {@code theme-resources/templates} (scoutid-chooser.ftl,
 * scoutid-continue.ftl) to every login theme that does not provide its own copy. The Keycloakify
 * theme overrides them by shipping templates with the same names.
 */
public class ScoutidThemeResourceProviderFactory extends ClasspathThemeResourceProviderFactory {
    public static final String ID = "scoutid-chooser-templates";

    public ScoutidThemeResourceProviderFactory() {
        super(ID, ScoutidThemeResourceProviderFactory.class.getClassLoader());
    }
}
