package se.scouterna.keycloak.chooser;

import java.util.Arrays;
import java.util.Locale;

/**
 * How an account in the device cookie was opened in this browser. The names say what the session is, not how the
 * person proved who they are: that is the person session's assurance ({@code LinkPolicy.Assurance}).
 */
public enum AuthMethod {
    /** Logged in with the account's own Scoutnet password. Counts as "self". */
    PASSWORD,
    /** Member session opened through the person's self link. Counts as "self". */
    LINK_SELF,
    /** Member session opened through a guardian link. Never "self". */
    LINK_GUARDIAN,
    /** The person session (anchor of the linked sessions). Never offered to a service. */
    PERSON;

    /** The value stored in the device cookie and in the session note: the lower-case name with dashes. */
    public String id() {
        return name().toLowerCase(Locale.ROOT).replace('_', '-');
    }

    /** @return null for an unknown id. */
    public static AuthMethod fromId(String id) {
        return Arrays.stream(values()).filter(m -> m.id().equals(id)).findFirst().orElse(null);
    }

    /** A session opened through one of a person's links. */
    public boolean isLinked() {
        return this == LINK_SELF || this == LINK_GUARDIAN;
    }
}
