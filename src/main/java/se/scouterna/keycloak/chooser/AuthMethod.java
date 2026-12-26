package se.scouterna.keycloak.chooser;

/**
 * How an account in the device cookie was authenticated in this browser.
 * Phase 1 only produces {@link #PASSWORD}; the other values exist so the eligibility
 * filter ({@link AccountEligibility}) can be extended in later phases without
 * changing the cookie format.
 */
public enum AuthMethod {
    /** Logged in with the account's own Scoutnet password. Counts as "self". */
    PASSWORD("password"),
    /** Phase 2: e-ID login for the account holder's own account. Counts as "self". */
    BANKID_SELF("bankid-self"),
    /** Phase 2: session opened through a guardian link. Never "self". */
    BANKID_GUARDIAN("bankid-guardian");

    private final String id;

    AuthMethod(String id) {
        this.id = id;
    }

    public String id() {
        return id;
    }

    public static AuthMethod fromId(String id) {
        for (AuthMethod m : values()) {
            if (m.id.equals(id)) return m;
        }
        return null;
    }
}
