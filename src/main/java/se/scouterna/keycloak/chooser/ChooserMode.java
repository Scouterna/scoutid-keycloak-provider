package se.scouterna.keycloak.chooser;

import java.util.Locale;

/** The two login methods a service can choose (design doc, "Two login methods"). */
public enum ChooserMode {
    SELF_ONLY,
    ACCOUNT_CHOOSER;

    /** The value in the authenticator config: the lower-case name. */
    public String id() {
        return name().toLowerCase(Locale.ROOT);
    }

    /** @return the mode with this id; anything unknown is the safe one, {@link #SELF_ONLY}. */
    public static ChooserMode fromId(String id) {
        return ACCOUNT_CHOOSER.id().equals(id) ? ACCOUNT_CHOOSER : SELF_ONLY;
    }
}
