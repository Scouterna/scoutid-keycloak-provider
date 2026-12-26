package se.scouterna.keycloak.chooser;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class AccountEligibilityTest {
    @Test
    void selfOnlyAcceptsSelfMethodsOnly() {
        AccountEligibility e = AccountEligibility.DEFAULT;
        assertTrue(e.check(ChooserMode.SELF_ONLY, AuthMethod.PASSWORD).eligible());
        assertTrue(e.check(ChooserMode.SELF_ONLY, AuthMethod.BANKID_SELF).eligible());
        AccountEligibility.Result r = e.check(ChooserMode.SELF_ONLY, AuthMethod.BANKID_GUARDIAN);
        assertFalse(r.eligible());
        assertEquals(AccountEligibility.REASON_NOT_AVAILABLE_HERE, r.reason());
    }

    @Test
    void chooserAcceptsEverything() {
        for (AuthMethod m : AuthMethod.values()) {
            assertTrue(AccountEligibility.DEFAULT.check(ChooserMode.ACCOUNT_CHOOSER, m).eligible());
        }
    }
}
