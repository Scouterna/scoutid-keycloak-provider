package se.scouterna.keycloak.chooser;

/**
 * Extension point: decides whether an account in the browser may be used by a service,
 * given the service's {@link ChooserMode}. Pure function of (mode, how the account was
 * authenticated), so it is trivially unit-testable.
 *
 * Phase 2 adds guardian sessions simply by recording {@link AuthMethod#BANKID_GUARDIAN} in the
 * device cookie; {@link #DEFAULT} already rejects those for self-only services.
 */
@FunctionalInterface
public interface AccountEligibility {

    /** Reason key shown to the user for a greyed-out account. */
    String REASON_NOT_AVAILABLE_HERE = "not_available_here";

    Result check(ChooserMode mode, AuthMethod method);

    record Result(boolean eligible, String reason) {
        public static Result ok() {
            return new Result(true, null);
        }

        public static Result no(String reason) {
            return new Result(false, reason);
        }
    }

    AccountEligibility DEFAULT = (mode, method) -> {
        if (mode == ChooserMode.ACCOUNT_CHOOSER) return Result.ok();
        // SELF_ONLY: only sessions where the account holder is the one who logged in.
        return switch (method) {
            case PASSWORD, BANKID_SELF -> Result.ok();
            case BANKID_GUARDIAN -> Result.no(REASON_NOT_AVAILABLE_HERE);
        };
    };
}
