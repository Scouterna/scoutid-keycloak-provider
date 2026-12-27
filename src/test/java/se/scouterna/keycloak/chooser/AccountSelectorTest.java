package se.scouterna.keycloak.chooser;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static se.scouterna.keycloak.chooser.AccountSelector.Candidate;
import static se.scouterna.keycloak.chooser.AccountSelector.Outcome.*;

/** One test per row of the selection rules. */
class AccountSelectorTest {

    private static final Candidate A = new Candidate("A", true, false);
    private static final Candidate B = new Candidate("B", true, false);
    private static final Candidate B_EXPIRED = new Candidate("B", false, false);
    private static final Candidate B_HINTED = new Candidate("B", true, true);
    private static final Candidate B_EXPIRED_HINTED = new Candidate("B", false, true);
    private static final Candidate A_HINTED = new Candidate("A", true, true);

    private static AccountSelector.Decision decide(List<Candidate> accounts, String bound, String prompt) {
        return AccountSelector.decide(accounts, bound, prompt, false);
    }

    private static AccountSelector.Decision hinted(List<Candidate> accounts, String bound, String prompt) {
        return AccountSelector.decide(accounts, bound, prompt, true);
    }

    private static void check(AccountSelector.Outcome outcome, String user, AccountSelector.Decision d) {
        assertEquals(outcome, d.outcome());
        assertEquals(user, d.userId());
    }

    // no prompt
    @Test void noAccountsGoesToThePasswordForm() { check(LOGIN, null, decide(List.of(), null, null)); }
    @Test void anInteractiveLoginShowsTheChooserEvenWithABindingOrOneAccount() {
        check(CHOOSER, null, decide(List.of(A), null, null));
        check(CHOOSER, null, decide(List.of(A), "A", null));
        check(CHOOSER, null, decide(List.of(A, B), "B", null));
    }
    @Test void expiredAccountsAndUnusableBindingsShowTheChooser() {
        check(CHOOSER, null, decide(List.of(B_EXPIRED), null, null));
        check(CHOOSER, null, decide(List.of(A, B_EXPIRED), "B", null));
        check(CHOOSER, null, decide(List.of(A), "gone", null));
    }
    @Test void blankPromptIsNoPrompt() { check(CHOOSER, null, decide(List.of(A), null, "  ")); }

    // login_hint: the website says which account it means
    @Test void aHintToTheBoundLiveAccountIsUsedSilently() {
        check(SILENT, "B", hinted(List.of(A, B_HINTED), "B", null));
    }
    @Test void aHintToAnotherLiveAccountShowsTheChooser() {
        check(CHOOSER, null, hinted(List.of(A, B_HINTED), "A", null));
        check(CHOOSER, null, hinted(List.of(A, B_HINTED), null, null));
        check(CHOOSER, null, hinted(List.of(A_HINTED, B_EXPIRED), "B", null));
        check(CHOOSER, null, hinted(List.of(A_HINTED), null, null));
    }
    @Test void aHintThatMatchesSeveralAccountsShowsTheChooser() {
        check(CHOOSER, null, hinted(List.of(A_HINTED, B_HINTED), "A", null));
        check(ACCOUNT_SELECTION_REQUIRED, null, hinted(List.of(A_HINTED, B_HINTED), "A", "none"));
    }
    @Test void aHintToAnExpiredAccountOpensThePasswordFormForIt() {
        check(PASSWORD, "B", hinted(List.of(A, B_EXPIRED_HINTED), null, null));
        check(PASSWORD, "B", hinted(List.of(A, B_EXPIRED_HINTED), "A", null));
        check(PASSWORD, "B", hinted(List.of(B_EXPIRED_HINTED), null, null));
    }
    @Test void aHintThatMatchesNothingShowsTheChooserNeverTheBinding() {
        check(CHOOSER, null, hinted(List.of(A), "A", null));
        check(CHOOSER, null, hinted(List.of(A, B), "A", null));
        check(LOGIN, null, hinted(List.of(), null, null));
    }

    @Test void aHintDoesNotSkipTheChooserUnderSelectAccount() { check(CHOOSER, null, hinted(List.of(A, B_HINTED), null, "select_account")); }

    // prompt=select_account
    @Test void selectAccountAlwaysShowsTheChooserEvenWithABindingOrOneAccount() {
        check(CHOOSER, null, decide(List.of(A, B), "A", "select_account"));
        check(CHOOSER, null, decide(List.of(A), null, "select_account"));
    }
    @Test void selectAccountWithoutAccountsGoesToThePasswordForm() { check(LOGIN, null, decide(List.of(), null, "select_account")); }
    @Test void selectAccountShowsExpiredAccountsToo() { check(CHOOSER, null, decide(List.of(B_EXPIRED), null, "select_account")); }

    // prompt=login
    @Test void promptLoginNeverReusesASession() { check(LOGIN, null, decide(List.of(A, B), "A", "login")); }
    @Test void promptLoginCombinedWithSelectAccountStillLogsIn() { check(LOGIN, null, decide(List.of(A, B), "A", "select_account login")); }

    // prompt=none
    @Test void noneUsesTheBinding() { check(SILENT, "B", decide(List.of(A, B), "B", "none")); }
    @Test void noneUsesTheHintOnlyIfItIsTheBinding() { check(SILENT, "B", hinted(List.of(A, B_HINTED), "B", "none")); }
    @Test void noneWithAHintToAnotherAccountIsAmbiguousAndGivesNothingAway() {
        check(ACCOUNT_SELECTION_REQUIRED, null, hinted(List.of(A, B_HINTED), "A", "none"));
        check(ACCOUNT_SELECTION_REQUIRED, null, hinted(List.of(A, B_HINTED), null, "none"));
    }
    @Test void noneAnswersAHintTheSameWhetherOrNotItNamesAnAccountOfTheDevice() {
        // bound to A, hint names B (on the device) or X (not): the same answer, so the website learns nothing about the device
        var onDevice = hinted(List.of(A, B_HINTED), "A", "none");
        var notOnDevice = hinted(List.of(A, B), "A", "none");
        assertEquals(onDevice, notOnDevice);
        var expired = hinted(List.of(A, B_EXPIRED_HINTED), "A", "none");
        assertEquals(onDevice, expired);
    }
    @Test void noneWithAHintAndNoLiveAccountIsLoginRequiredWhateverTheHintNames() {
        check(LOGIN, null, hinted(List.of(B_EXPIRED_HINTED), null, "none"));
        check(LOGIN, null, hinted(List.of(), null, "none"));
    }
    @Test void noneNeverUsesTheOnlyLiveAccountOfAWebsiteBoundElsewhere() { check(ACCOUNT_SELECTION_REQUIRED, null, decide(List.of(A), "gone", "none")); }
    @Test void noneUsesAHintToTheOnlyLiveAccountOfAnUnboundWebsite() { check(SILENT, "A", hinted(List.of(A_HINTED, B_EXPIRED), null, "none")); }
    @Test void noneUsesTheOnlyLiveAccount() { check(SILENT, "A", decide(List.of(A, B_EXPIRED), null, "none")); }
    @Test void noneWithTwoLiveAccountsAndNoBindingIsAmbiguous() { check(ACCOUNT_SELECTION_REQUIRED, null, decide(List.of(A, B), null, "none")); }
    @Test void noneWithAnExpiredBindingIsAmbiguous() { check(ACCOUNT_SELECTION_REQUIRED, null, decide(List.of(A, B_EXPIRED), "B", "none")); }
    @Test void noneWithoutLiveAccountsIsLoginRequired() {
        check(LOGIN, null, decide(List.of(), null, "none"));
        check(LOGIN, null, decide(List.of(B_EXPIRED), null, "none"));
    }
    @Test void noneWinsOverSelectAccountAndLogin() {
        check(SILENT, "A", decide(List.of(A), null, "none select_account"));
        check(SILENT, "A", decide(List.of(A), null, "none login"));
    }
    @Test void promptValuesAreCaseInsensitive() { check(CHOOSER, null, decide(List.of(A, B), "A", "SELECT_ACCOUNT")); }
}
