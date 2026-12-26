package se.scouterna.keycloak.chooser;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class AccountEligibilityTest {
    @Test
    void selfOnlyAcceptsSelfMethodsOnly() {
        assertTrue(AccountEligibility.check(ChooserMode.SELF_ONLY, AuthMethod.PASSWORD));
        assertTrue(AccountEligibility.check(ChooserMode.SELF_ONLY, AuthMethod.LINK_SELF));
        assertFalse(AccountEligibility.check(ChooserMode.SELF_ONLY, AuthMethod.LINK_GUARDIAN));
    }

    @Test
    void chooserAcceptsEveryAccountMethod() {
        for (AuthMethod m : AuthMethod.values()) {
            if (m != AuthMethod.PERSON) assertTrue(AccountEligibility.check(ChooserMode.ACCOUNT_CHOOSER, m));
        }
    }

    @Test
    void personSessionIsNeverOffered() {
        for (ChooserMode mode : ChooserMode.values()) assertFalse(AccountEligibility.check(mode, AuthMethod.PERSON));
    }

    @Test
    void anUnknownModeInTheConfigIsSelfOnly() {
        assertEquals(ChooserMode.SELF_ONLY, ChooserMode.fromId(null));
        assertEquals(ChooserMode.SELF_ONLY, ChooserMode.fromId("account-chooser"));
        assertEquals(ChooserMode.ACCOUNT_CHOOSER, ChooserMode.fromId("account_chooser"));
    }
}
