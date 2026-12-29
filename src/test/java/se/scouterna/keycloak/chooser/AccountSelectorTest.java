package se.scouterna.keycloak.chooser;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static se.scouterna.keycloak.chooser.AccountSelector.Candidate;
import static se.scouterna.keycloak.chooser.AccountSelector.Outcome.*;

/** The selection rules, one row each. */
class AccountSelectorTest {

    private static final Candidate A = new Candidate("A", true, false);
    private static final Candidate B = new Candidate("B", true, false);
    private static final Candidate B_EXPIRED = new Candidate("B", false, false);
    private static final Candidate B_HINTED = new Candidate("B", true, true);
    private static final Candidate B_EXPIRED_HINTED = new Candidate("B", false, true);
    private static final Candidate A_HINTED = new Candidate("A", true, true);

    private record Row(String what, List<Candidate> accounts, String bound, String prompt, boolean hinted,
                       AccountSelector.Outcome outcome, String user) {}

    @Test
    void theSelectionRules() {
        for (Row row : List.of(
            new Row("no accounts", List.of(), null, null, false, LOGIN, null),
            new Row("a live binding", List.of(A, B), "B", null, false, CHOOSER, null),
            new Row("the only account", List.of(A), null, null, false, CHOOSER, null),
            new Row("two accounts, no binding", List.of(A, B), null, null, false, CHOOSER, null),
            new Row("an expired binding, one live account", List.of(A, B_EXPIRED), "B", null, false, CHOOSER, null),
            new Row("only an expired account", List.of(B_EXPIRED), null, null, false, CHOOSER, null),
            new Row("only an expired account, bound", List.of(B_EXPIRED), "B", null, false, CHOOSER, null),
            new Row("one live, one expired", List.of(A, B_EXPIRED), null, null, false, CHOOSER, null),
            new Row("bound to an unknown account", List.of(A), "gone", null, false, CHOOSER, null),
            new Row("bound to an unknown account, none", List.of(A), "gone", "none", false, ACCOUNT_SELECTION_REQUIRED, null),
            new Row("blank prompt", List.of(A), null, "  ", false, CHOOSER, null),
            new Row("hint is the binding", List.of(A, B_HINTED), "B", null, true, SILENT, "B"),
            new Row("hint is the only live account, unbound", List.of(A_HINTED, B_EXPIRED), null, null, true, CHOOSER, null),
            new Row("hint is a live account, not the binding", List.of(A, B_HINTED), "A", null, true, CHOOSER, null),
            new Row("hint, two live accounts, unbound", List.of(A, B_HINTED), null, null, true, CHOOSER, null),
            new Row("hint is the only live account, bound elsewhere", List.of(A_HINTED, B_EXPIRED), "B", null, true, CHOOSER, null),
            new Row("hint matches several", List.of(A_HINTED, B_HINTED), "A", null, true, CHOOSER, null),
            new Row("hint matches several, none", List.of(A_HINTED, B_HINTED), "A", "none", true, ACCOUNT_SELECTION_REQUIRED, null),
            new Row("hint is expired", List.of(A, B_EXPIRED_HINTED), null, null, true, PASSWORD, "B"),
            new Row("hint is expired, bound elsewhere", List.of(A, B_EXPIRED_HINTED), "A", null, true, PASSWORD, "B"),
            new Row("hint is the only account, expired", List.of(B_EXPIRED_HINTED), null, null, true, PASSWORD, "B"),
            new Row("hint matches nothing", List.of(A, B), "A", null, true, CHOOSER, null),
            new Row("hint, no accounts", List.of(), null, null, true, LOGIN, null),
            new Row("hint to another account than the only one", List.of(A), null, null, true, CHOOSER, null),
            new Row("hint to another account than the only, bound one", List.of(A), "A", null, true, CHOOSER, null),
            new Row("hint under select_account", List.of(A, B_HINTED), null, "select_account", true, CHOOSER, null),
            new Row("select_account with a binding", List.of(A, B), "A", "select_account", false, CHOOSER, null),
            new Row("select_account with one account", List.of(A), null, "select_account", false, CHOOSER, null),
            new Row("select_account without accounts", List.of(), null, "select_account", false, LOGIN, null),
            new Row("select_account, expired account", List.of(B_EXPIRED), null, "select_account", false, CHOOSER, null),
            new Row("prompt=login", List.of(A, B), "A", "login", false, LOGIN, null),
            new Row("select_account login", List.of(A, B), "A", "select_account login", false, LOGIN, null),
            new Row("prompt is case insensitive", List.of(A, B), "A", "SELECT_ACCOUNT", false, CHOOSER, null),
            new Row("none uses the binding", List.of(A, B), "B", "none", false, SILENT, "B"),
            new Row("none, hint is the binding", List.of(A, B_HINTED), "B", "none", true, SILENT, "B"),
            new Row("none, hint on the device", List.of(A, B_HINTED), "A", "none", true, ACCOUNT_SELECTION_REQUIRED, null),
            new Row("none, hint not on the device", List.of(A, B), "A", "none", true, ACCOUNT_SELECTION_REQUIRED, null),
            new Row("none, hint expired", List.of(A, B_EXPIRED_HINTED), "A", "none", true, ACCOUNT_SELECTION_REQUIRED, null),
            new Row("none, hint, unbound", List.of(A, B_HINTED), null, "none", true, ACCOUNT_SELECTION_REQUIRED, null),
            new Row("none, hint expired, nothing live", List.of(B_EXPIRED_HINTED), null, "none", true, LOGIN, null),
            new Row("none, hint, no accounts", List.of(), null, "none", true, LOGIN, null),
            new Row("none, hint is the only live account, unbound", List.of(A_HINTED, B_EXPIRED), null, "none", true, SILENT, "A"),
            new Row("none, one live account", List.of(A, B_EXPIRED), null, "none", false, SILENT, "A"),
            new Row("none, two live accounts", List.of(A, B), null, "none", false, ACCOUNT_SELECTION_REQUIRED, null),
            new Row("none, expired binding", List.of(A, B_EXPIRED), "B", "none", false, ACCOUNT_SELECTION_REQUIRED, null),
            new Row("none, no accounts", List.of(), null, "none", false, LOGIN, null),
            new Row("none, only expired", List.of(B_EXPIRED), null, "none", false, LOGIN, null),
            new Row("none wins over select_account", List.of(A), null, "none select_account", false, SILENT, "A"),
            new Row("none wins over login", List.of(A), null, "none login", false, SILENT, "A"))) {
            AccountSelector.Decision d = AccountSelector.decide(row.accounts(), row.bound(), row.prompt(), row.hinted());
            assertEquals(row.outcome(), d.outcome(), row.what());
            assertEquals(row.user(), d.userId(), row.what());
        }
    }
}
