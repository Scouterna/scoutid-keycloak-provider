package se.scouterna.keycloak.chooser;

import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * The account selection rules of the design doc as a pure function, so every row is unit-tested.
 *
 * <pre>
 * prompt=login           password form, never reuse a session
 * prompt=select_account  chooser (password form if the device has no account)
 * login_hint             silent only if it names the bound live account. One expired account: the password form for it (D35).
 *                        Anything else: the chooser, with the hinted account first. Never the binding or another account instead
 * no hint, no prompt     the chooser, also with one account and a binding: the user sees who they continue as and can use
 *                        another account. No account: the password form
 * prompt=none            the bound live account; else the only live account of a website without binding; else
 *                        account_selection_required (no live account: login_required, from Keycloak). A hint is used only if it
 *                        names that same account, and otherwise the answer does not depend on whether it names an account of
 *                        the device
 * </pre>
 *
 * SAML: IsPassive counts as prompt=none, ForceAuthn as prompt=login, a Subject NameID as login_hint.
 *
 * A login where the user has just entered the password never reaches these rules a second time: the chooser is a step before
 * the password form. The binding (the account a website used last) is what prompt=none uses.
 *
 * Under prompt=none a website must not learn which accounts a browser holds, nor get tokens for an account it was never bound
 * to, so only the bound or the only account is used. A website bound to another account (D7) never gets "the only account"
 * either: with the device cookie missing, an account adopted from KEYCLOAK_IDENTITY is the last used account, not necessarily
 * the one this website uses.
 */
public final class AccountSelector {

    private AccountSelector() {}

    /** An account of the device. {@code live}: its session is alive. Expired accounts are still offered (D35). */
    public record Candidate(String userId, boolean live, boolean matchesLoginHint) {}

    public enum Outcome {
        /** Attach this account's session without showing anything. */
        SILENT,
        /** Open the password form for this (expired) account, member number prefilled. */
        PASSWORD,
        /** Show the account chooser. */
        CHOOSER,
        /** Go on to the password form. Under prompt=none Keycloak turns that into login_required. */
        LOGIN,
        /** prompt=none and the choice is ambiguous: answer account_selection_required. */
        ACCOUNT_SELECTION_REQUIRED
    }

    public record Decision(Outcome outcome, String userId) {
        private static Decision of(Outcome o) {
            return new Decision(o, null);
        }
    }

    /**
     * @param accounts the accounts of this device
     * @param boundUserId the account the website is bound to (may be expired or unknown), or null
     * @param prompt the OIDC prompt value (space separated), or null
     * @param hinted whether the request has a login_hint (matching accounts are marked in {@code accounts})
     */
    public static Decision decide(List<Candidate> accounts, String boundUserId, String prompt, boolean hinted) {
        Set<String> prompts = prompt == null || prompt.isBlank() ? Set.of() : Set.of(prompt.trim().toLowerCase(Locale.ROOT).split("\\s+"));
        boolean passive = prompts.contains("none");
        if (prompts.contains("login") && !passive) return Decision.of(Outcome.LOGIN);
        if (prompts.contains("select_account") && !passive) return Decision.of(accounts.isEmpty() ? Outcome.LOGIN : Outcome.CHOOSER);

        List<Candidate> live = accounts.stream().filter(Candidate::live).toList();
        Candidate bound = live.stream().filter(c -> c.userId().equals(boundUserId)).findFirst().orElse(null);
        // a binding that is not a live account of the device: expired, or unknown
        boolean boundElsewhere = boundUserId != null && bound == null;

        List<Candidate> matches = accounts.stream().filter(Candidate::matchesLoginHint).toList();
        Candidate match = matches.size() == 1 ? matches.get(0) : null;

        if (passive) {
            Candidate silent = bound != null ? bound : live.size() == 1 && !boundElsewhere ? live.get(0) : null;
            if (hinted && silent != match) silent = null;
            if (silent != null) return new Decision(Outcome.SILENT, silent.userId());
            return Decision.of(live.isEmpty() ? Outcome.LOGIN : Outcome.ACCOUNT_SELECTION_REQUIRED);
        }
        if (match != null && !match.live()) return new Decision(Outcome.PASSWORD, match.userId());
        if (match != null && match.equals(bound)) return new Decision(Outcome.SILENT, match.userId());
        return Decision.of(accounts.isEmpty() ? Outcome.LOGIN : Outcome.CHOOSER);
    }
}
