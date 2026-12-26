package se.scouterna.keycloak.chooser;

/**
 * Whether an account in the browser may be used by a service, given the service's {@link ChooserMode} and how the
 * account was opened. A person session is never offered, and a guardian session never to a self-only service.
 */
final class AccountEligibility {

    /** Reason key shown to the user for a greyed-out account. */
    static final String NOT_AVAILABLE_HERE = "notAvailableHere";

    private AccountEligibility() {}

    static boolean check(ChooserMode mode, AuthMethod method) {
        return switch (method) {
            case PERSON -> false;
            case PASSWORD, LINK_SELF -> true;
            case LINK_GUARDIAN -> mode == ChooserMode.ACCOUNT_CHOOSER;
        };
    }
}
