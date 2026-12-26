package se.scouterna.keycloak.chooser;

/**
 * How an account in the device cookie was authenticated in this browser. The eligibility filter
 * ({@link AccountEligibility}) works on this value.
 */
public enum AuthMethod {
    /** Logged in with the account's own Scoutnet password. Counts as "self". */
    PASSWORD("password"),
    /** Member session opened through the person's self link. Counts as "self". */
    BANKID_SELF("bankid-self"),
    /** Member session opened through a guardian link. Never "self". */
    BANKID_GUARDIAN("bankid-guardian"),
    /** The person session (anchor of the linked sessions). Never offered to a service. */
    PERSON("person");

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
