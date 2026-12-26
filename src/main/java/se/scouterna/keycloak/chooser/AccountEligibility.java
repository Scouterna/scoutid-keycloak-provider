package se.scouterna.keycloak.chooser;

/**
 * Extension point: decides whether an account in the browser may be used by a service,
 * given the service's {@link ChooserMode}. Pure function of (mode, how the account was
 * authenticated), so it is trivially unit-testable.
 *
 * A person session is never offered to a service, and a guardian session never to a self-only service.
 */
@FunctionalInterface
public interface AccountEligibility {

    /** Reason key shown to the user for a greyed-out account. */
    String REASON_NOT_AVAILABLE_HERE = "notAvailableHere";

    Result check(ChooserMode mode, AuthMethod method);

    record Result(boolean eligible, String reason) {
        public static Result ok() {
            return new Result(true, null);
        }

        public static Result no(String reason) {
            return new Result(false, reason);
        }
    }

    AccountEligibility DEFAULT = (mode, method) -> switch (method) {
        case PERSON -> Result.no(REASON_NOT_AVAILABLE_HERE);
        case PASSWORD, BANKID_SELF -> Result.ok();
        // Only self-only services refuse accounts reached through someone else's login.
        case BANKID_GUARDIAN -> mode == ChooserMode.ACCOUNT_CHOOSER ? Result.ok() : Result.no(REASON_NOT_AVAILABLE_HERE);
    };
}
