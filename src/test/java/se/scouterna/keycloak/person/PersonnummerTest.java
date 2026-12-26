package se.scouterna.keycloak.person;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.*;

class PersonnummerTest {

    @Test
    void normalizesAllInputForms() {
        assertEquals("190001010001", Personnummer.normalize("190001010001"));
        assertEquals("190001010001", Personnummer.normalize("19000101-0001"));
        assertEquals("190001010001", Personnummer.normalize(" 19000101-0001 "));
        assertEquals("200501011234", Personnummer.normalize("050101-1234"));
        assertEquals("200501011234", Personnummer.normalize("0501011234"));
    }

    @Test
    void tenDigitYearInTheFutureMeansPreviousCentury() {
        assertEquals("19" + "99" + "01011234", Personnummer.normalize("9901011234"));
    }

    @Test
    void rejectsAnythingElse() {
        assertNull(Personnummer.normalize(null));
        assertNull(Personnummer.normalize("9100001"));
        assertNull(Personnummer.normalize("forelder.a@example.test"));
        assertNull(Personnummer.normalize("19000101000"));
    }

    @Test
    void masksAllButTheBirthDate() {
        assertEquals("19000101-••••", Personnummer.mask("190001010001"));
    }

    @Test
    void hmacIsKeyedDeterministicAndHidesTheNumber() {
        byte[] k1 = "key-one".getBytes(StandardCharsets.UTF_8);
        byte[] k2 = "key-two".getBytes(StandardCharsets.UTF_8);
        String h = Personnummer.hmac("190001010001", k1);
        assertEquals(h, Personnummer.hmac("190001010001", k1));
        assertNotEquals(h, Personnummer.hmac("190001010001", k2));
        assertNotEquals(h, Personnummer.hmac("190001020002", k1));
        assertEquals(64, h.length());
        assertFalse(h.contains("190001010001"));
    }

    @Test
    void hmacMatchesTheRfc4231Vector() {
        // RFC 4231 test case 2: key "Jefe", data "what do ya want for nothing?"
        assertEquals("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
            Personnummer.hmac("what do ya want for nothing?", "Jefe".getBytes(StandardCharsets.UTF_8)));
    }
}
