package se.scouterna.keycloak;

import org.junit.jupiter.api.Test;

import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class TokenCipherTest {

    static final String KEY = "a-token-key-of-at-least-32-characters";
    static final String OTHER_KEY = "another-token-key-of-32-characters!!!";
    private static final String TOKEN = "eyJhbGciOiJub25lIn0.fixture.token";
    private static final String[] CONTEXT = {"scoutnet-token", "realm-a", "user-1"};

    private final TokenCipher cipher = new TokenCipher(Map.of(TokenCipher.ACTIVE, KEY));

    @Test
    void roundTrip() {
        String value = cipher.encrypt(TOKEN, CONTEXT);
        assertTrue(value.matches("v1\\.[A-Za-z0-9_-]{8}\\.[A-Za-z0-9_-]+"), value);
        assertTrue(TokenCipher.isEncrypted(value));
        assertFalse(value.contains("fixture"));
        TokenCipher.Decrypted decrypted = cipher.decrypt(value, CONTEXT);
        assertEquals(TOKEN, decrypted.token());
        assertFalse(decrypted.previousKey());
    }

    @Test
    void everyEncryptionHasItsOwnIv() {
        String a = cipher.encrypt(TOKEN, CONTEXT);
        String b = cipher.encrypt(TOKEN, CONTEXT);
        assertFalse(Arrays.equals(Arrays.copyOf(data(a), 12), Arrays.copyOf(data(b), 12)));
        assertNotEquals(a, b);
    }

    @Test
    void anotherUserRealmOrPurposeCannotDecrypt() {
        String value = cipher.encrypt(TOKEN, CONTEXT);
        assertNull(cipher.decrypt(value, "scoutnet-token", "realm-a", "user-2"));
        assertNull(cipher.decrypt(value, "scoutnet-token", "realm-b", "user-1"));
        assertNull(cipher.decrypt(value, "guardian-token", "realm-a", "user-1"));
    }

    @Test
    void anAlteredOrMalformedValueDoesNotDecrypt() {
        String value = cipher.encrypt(TOKEN, CONTEXT);
        String prefix = value.substring(0, value.lastIndexOf('.') + 1);
        byte[] data = data(value);
        for (int i : new int[] {0, 12, data.length - 1}) { // IV, ciphertext, tag
            byte[] altered = data.clone();
            altered[i] ^= 1;
            assertNull(cipher.decrypt(prefix + Base64.getUrlEncoder().withoutPadding().encodeToString(altered), CONTEXT));
        }
        for (String bad : new String[] {prefix, prefix + "AAAA", prefix + "not base64!", "v1.", "v1.x", value + ".x", "clear"}) {
            assertNull(cipher.decrypt(bad, CONTEXT), bad);
        }
    }

    @Test
    void anUnknownKeyCannotDecrypt() {
        String value = new TokenCipher(Map.of(TokenCipher.ACTIVE, OTHER_KEY)).encrypt(TOKEN, CONTEXT);
        assertNull(cipher.decrypt(value, CONTEXT));
    }

    @Test
    void thePreviousKeyDecryptsButDoesNotEncrypt() {
        String old = new TokenCipher(Map.of(TokenCipher.ACTIVE, OTHER_KEY)).encrypt(TOKEN, CONTEXT);
        TokenCipher rotated = new TokenCipher(Map.of(TokenCipher.ACTIVE, KEY, TokenCipher.PREVIOUS, OTHER_KEY));
        TokenCipher.Decrypted decrypted = rotated.decrypt(old, CONTEXT);
        assertEquals(TOKEN, decrypted.token());
        assertTrue(decrypted.previousKey());
        assertNotNull(cipher.decrypt(rotated.encrypt(TOKEN, CONTEXT), CONTEXT), "encrypts with the active key");
    }

    @Test
    void withoutAUsableActiveKeyNothingWorks() {
        String value = cipher.encrypt(TOKEN, CONTEXT);
        for (Map<String, String> env : java.util.List.of(Map.<String, String>of(), Map.of(TokenCipher.ACTIVE, " "),
                Map.of(TokenCipher.PREVIOUS, KEY))) {
            TokenCipher unset = new TokenCipher(env);
            assertFalse(unset.configured());
            assertNull(unset.decrypt(value, CONTEXT));
            assertThrows(IllegalStateException.class, () -> unset.encrypt(TOKEN, CONTEXT));
        }
        assertTrue(new TokenCipher(Map.of(TokenCipher.ACTIVE, "x".repeat(32))).configured());
    }

    @Test
    void aKeyThatIsSetButTooShortIsRefused() {
        for (String name : new String[] {TokenCipher.ACTIVE, TokenCipher.PREVIOUS}) {
            IllegalStateException e = assertThrows(IllegalStateException.class,
                () -> new TokenCipher(Map.of(name, "x".repeat(31))));
            assertTrue(e.getMessage().startsWith(name), e.getMessage());
        }
    }

    @Test
    void aReusedSecretStillGivesEachUseItsOwnKeyId() {
        Map<String, String> env = Map.of("A", KEY);
        assertNotEquals(new EnvSecrets(env, "A", "B", "token").activeKid(),
            new EnvSecrets(env, "A", "B", "device cookie").activeKid());
    }

    /** RFC 5869, test case 3 (no salt, no info), first block. */
    @Test
    void hkdfMatchesTheRfc() throws GeneralSecurityException {
        byte[] ikm = new byte[22];
        Arrays.fill(ikm, (byte) 0x0b);
        assertEquals("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d",
            HexFormat.of().formatHex(TokenCipher.hkdf(ikm, new byte[0])));
    }

    @Test
    void theTokenIsNotInToString() {
        assertFalse(cipher.decrypt(cipher.encrypt(TOKEN, CONTEXT), CONTEXT).toString().contains("fixture"));
    }

    private static byte[] data(String value) {
        return Base64.getUrlDecoder().decode(value.substring(value.lastIndexOf('.') + 1));
    }
}
