package se.scouterna.keycloak.chooser;

import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * The selection rules table from the design doc ("Account selection rules") as a pure function.
 * No Keycloak classes, so every row is unit-tested.
 */
public final class AccountSelector {

    private AccountSelector() {}

    /** A live (session still valid) account in the browser, already filtered by eligibility. */
    public record Candidate(String sessionId, boolean eligible, boolean matchesLoginHint) {}

    public enum Outcome {
        /** Attach this account's session without showing anything. */
        SILENT,
        /** Show "Fortsätt som {name}" (exactly one eligible account, no binding). */
        CONTINUE_AS,
        /** Show the account chooser. */
        CHOOSER,
        /** Fall through to the password form (add account / first login). Under prompt=none Keycloak turns this into login_required. */
        LOGIN,
        /** prompt=none and the choice is ambiguous: return account_selection_required to the client. */
        ACCOUNT_SELECTION_REQUIRED
    }

    public record Decision(Outcome outcome, String sessionId, String preselectedSessionId) {
        static Decision of(Outcome o) {
            return new Decision(o, null, null);
        }

        static Decision of(Outcome o, String sid) {
            return new Decision(o, sid, null);
        }
    }

    /**
     * @param live             live accounts (dead sessions already pruned)
     * @param bindingSessionId the session this client is bound to in the device cookie (may be dead or null)
     * @param prompt           space-separated OIDC prompt value, or null
     */
    public static Decision decide(List<Candidate> live, String bindingSessionId, String prompt) {
        Set<String> prompts = prompt == null || prompt.isBlank()
            ? Set.of()
            : Set.of(prompt.trim().toLowerCase(Locale.ROOT).split("\\s+"));
        boolean passive = prompts.contains("none");

        List<Candidate> eligible = live.stream().filter(Candidate::eligible).toList();

        // prompt=login: the client wants a fresh credential check. Never reuse an existing session.
        if (prompts.contains("login") && !passive) {
            return Decision.of(Outcome.LOGIN);
        }

        Candidate bound = bindingSessionId == null ? null
            : eligible.stream().filter(c -> c.sessionId().equals(bindingSessionId)).findFirst().orElse(null);
        boolean bindingExpired = bindingSessionId != null
            && live.stream().noneMatch(c -> c.sessionId().equals(bindingSessionId));
        Candidate hinted = eligible.stream().filter(Candidate::matchesLoginHint).findFirst().orElse(null);

        if (prompts.contains("select_account") && !passive) {
            if (live.isEmpty()) return Decision.of(Outcome.LOGIN); // F1: never an empty chooser
            String pre = hinted != null ? hinted.sessionId() : null;
            return new Decision(Outcome.CHOOSER, null, pre);
        }

        // An explicit login_hint from the client beats the stored binding.
        if (passive) {
            if (hinted != null) return Decision.of(Outcome.SILENT, hinted.sessionId());
            if (bound != null) return Decision.of(Outcome.SILENT, bound.sessionId());
            if (eligible.isEmpty()) return Decision.of(Outcome.LOGIN); // -> login_required
            if (eligible.size() == 1 && !bindingExpired) return Decision.of(Outcome.SILENT, eligible.get(0).sessionId());
            return Decision.of(Outcome.ACCOUNT_SELECTION_REQUIRED);
        }

        if (hinted != null) return Decision.of(Outcome.SILENT, hinted.sessionId());
        if (bound != null) return Decision.of(Outcome.SILENT, bound.sessionId());          // F2
        if (live.isEmpty()) return Decision.of(Outcome.LOGIN);                               // F1
        if (bindingExpired) return Decision.of(Outcome.CHOOSER);                             // F8 / D7
        if (eligible.size() == 1) return Decision.of(Outcome.CONTINUE_AS, eligible.get(0).sessionId()); // F3 / D12
        return Decision.of(Outcome.CHOOSER);                                                 // F4 (and "only ineligible" case)
    }
}
