package se.scouterna.keycloak.person;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.time.LocalDate;
import java.util.HexFormat;

/**
 * Normalisation, masking and keyed hashing of Swedish personnummer. The clear number is only ever
 * held in memory during a login; what is stored is {@link #hmac}.
 */
public final class Personnummer {

    private Personnummer() {}

    /** @return 12 digits (YYYYMMDDNNNN), or null if the input is not a 10 or 12 digit number (dash allowed). */
    public static String normalize(String input) {
        if (input == null) return null;
        String digits = input.trim().replace("-", "");
        if (digits.matches("\\d{12}")) return digits;
        if (!digits.matches("\\d{10}")) return null;
        int year = Integer.parseInt(digits.substring(0, 2));
        int thisYear = LocalDate.now().getYear();
        // A two digit year in the future means the previous century.
        int century = year > thisYear % 100 ? thisYear / 100 - 1 : thisYear / 100;
        return century + digits;
    }

    /** "19800101-••••" for a normalised number. */
    public static String mask(String pnr12) {
        return pnr12.substring(0, 8) + "-••••";
    }

    /** HMAC-SHA256 over the normalised number, hex encoded. The key is a realm secret. */
    public static String hmac(String pnr12, byte[] key) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return HexFormat.of().formatHex(mac.doFinal(pnr12.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        } catch (java.security.GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }
}
