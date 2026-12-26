package se.scouterna.keycloak.chooser;

import org.junit.jupiter.api.Test;
import se.scouterna.keycloak.chooser.AccountSelector.Candidate;
import se.scouterna.keycloak.chooser.AccountSelector.Decision;
import se.scouterna.keycloak.chooser.AccountSelector.Outcome;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class AccountSelectorTest {

    private static Candidate c(String id) { return new Candidate(id, true, false); }
    private static Candidate hint(String id) { return new Candidate(id, true, true); }
    private static Candidate bad(String id) { return new Candidate(id, false, false); }

    @Test
    void noAccountsGoesToLogin() {
        assertEquals(Outcome.LOGIN, AccountSelector.decide(List.of(), null, null).outcome());
        assertEquals(Outcome.LOGIN, AccountSelector.decide(List.of(), null, "select_account").outcome());
    }

    @Test
    void bindingIsSilent() {
        Decision d = AccountSelector.decide(List.of(c("a"), c("b")), "b", null);
        assertEquals(Outcome.SILENT, d.outcome());
        assertEquals("b", d.sessionId());
    }

    @Test
    void bindingToIneligibleAccountIsIgnored() {
        Decision d = AccountSelector.decide(List.of(bad("a"), c("b")), "a", null);
        assertEquals(Outcome.CONTINUE_AS, d.outcome());
        assertEquals("b", d.sessionId());
    }

    @Test
    void oneEligibleNoBindingAsksToContinue() {
        Decision d = AccountSelector.decide(List.of(c("a"), bad("x")), null, null);
        assertEquals(Outcome.CONTINUE_AS, d.outcome());
        assertEquals("a", d.sessionId());
    }

    @Test
    void severalEligibleShowChooser() {
        assertEquals(Outcome.CHOOSER, AccountSelector.decide(List.of(c("a"), c("b")), null, null).outcome());
    }

    @Test
    void onlyIneligibleShowsChooserWithGreyedAccounts() {
        assertEquals(Outcome.CHOOSER, AccountSelector.decide(List.of(bad("a")), null, null).outcome());
    }

    @Test
    void expiredBindingShowsChooserEvenWithOneAccount() {
        // D7: bound session died, one other account left: still the chooser
        assertEquals(Outcome.CHOOSER, AccountSelector.decide(List.of(c("a")), "dead", null).outcome());
    }

    @Test
    void selectAccountAlwaysChooserEvenWithBinding() {
        Decision d = AccountSelector.decide(List.of(c("a"), c("b")), "a", "select_account");
        assertEquals(Outcome.CHOOSER, d.outcome());
        assertEquals(Outcome.CHOOSER, AccountSelector.decide(List.of(c("a")), "a", "select_account").outcome());
    }

    @Test
    void selectAccountCombinedWithOtherPromptValues() {
        assertEquals(Outcome.CHOOSER, AccountSelector.decide(List.of(c("a")), "a", "consent select_account").outcome());
    }

    @Test
    void promptNoneWithBindingIsSilent() {
        assertEquals(Outcome.SILENT, AccountSelector.decide(List.of(c("a"), c("b")), "a", "none").outcome());
    }

    @Test
    void promptNoneAmbiguousIsAccountSelectionRequired() {
        assertEquals(Outcome.ACCOUNT_SELECTION_REQUIRED, AccountSelector.decide(List.of(c("a"), c("b")), null, "none").outcome());
    }

    @Test
    void promptNoneExpiredBindingIsAccountSelectionRequired() {
        assertEquals(Outcome.ACCOUNT_SELECTION_REQUIRED, AccountSelector.decide(List.of(c("a")), "dead", "none").outcome());
    }

    @Test
    void promptNoneSingleEligibleIsSilent() {
        assertEquals(Outcome.SILENT, AccountSelector.decide(List.of(c("a"), bad("b")), null, "none").outcome());
    }

    @Test
    void promptNoneNothingEligibleFallsThroughToLoginRequired() {
        assertEquals(Outcome.LOGIN, AccountSelector.decide(List.of(), null, "none").outcome());
        assertEquals(Outcome.LOGIN, AccountSelector.decide(List.of(bad("a")), null, "none").outcome());
    }

    @Test
    void loginHintSelectsSilently() {
        Decision d = AccountSelector.decide(List.of(c("a"), hint("b")), null, null);
        assertEquals(Outcome.SILENT, d.outcome());
        assertEquals("b", d.sessionId());
    }

    @Test
    void loginHintBeatsBinding() {
        Decision d = AccountSelector.decide(List.of(hint("a"), c("b")), "b", null);
        assertEquals(Outcome.SILENT, d.outcome());
        assertEquals("a", d.sessionId());
        assertEquals("a", AccountSelector.decide(List.of(hint("a"), c("b")), "b", "none").sessionId());
    }

    @Test
    void loginHintToIneligibleAccountIsNotUsed() {
        List<Candidate> l = List.of(c("a"), new Candidate("b", false, true), c("c"));
        assertEquals(Outcome.CHOOSER, AccountSelector.decide(l, null, null).outcome());
    }

    @Test
    void loginHintPreselectsInChooserForSelectAccount() {
        Decision d = AccountSelector.decide(List.of(c("a"), hint("b")), null, "select_account");
        assertEquals(Outcome.CHOOSER, d.outcome());
        assertEquals("b", d.preselectedSessionId());
    }

    @Test
    void promptLoginForcesPasswordForm() {
        assertEquals(Outcome.LOGIN, AccountSelector.decide(List.of(c("a")), "a", "login").outcome());
    }

    @Test
    void promptIsCaseAndWhitespaceTolerant() {
        assertEquals(Outcome.CHOOSER, AccountSelector.decide(List.of(c("a")), "a", "  SELECT_ACCOUNT ").outcome());
    }
}
