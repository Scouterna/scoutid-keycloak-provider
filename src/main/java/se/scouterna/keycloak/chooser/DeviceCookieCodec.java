package se.scouterna.keycloak.chooser;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Base64;

/**
 * Serialises and signs the device cookie. Pure JDK + Jackson, no Keycloak classes.
 *
 * Wire format: {@code <kid>.<base64url(json)>.<base64url(hmac)>}
 * where hmac = HMAC-SHA256(derivedKey, realm + "." + kid + "." + base64url(json)) and
 * derivedKey = HMAC-SHA256(rawRealmKey, "scoutid-device-cookie-v1").
 *
 * The realm name is part of the MAC input so a cookie can never be replayed against another
 * realm even if the same key material were shared. The kid lets realm key rotation work: the
 * verifier looks the key up by kid (the caller supplies a key resolver).
 *
 * JSON: {"v":1,"a":[["sessionId","password"],...],"b":{"clientId":"sessionId"}}
 */
public final class DeviceCookieCodec {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final byte[] CONTEXT = "scoutid-device-cookie-v1".getBytes(StandardCharsets.UTF_8);
    private static final Base64.Encoder B64 = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder B64D = Base64.getUrlDecoder();
    /** Defensive cap so a hostile cookie cannot make us parse megabytes of JSON. */
    private static final int MAX_COOKIE_LENGTH = 8192;

    private DeviceCookieCodec() {}

    @FunctionalInterface
    public interface KeyResolver {
        /** @return raw key bytes for the given key id, or null if unknown/rotated away. */
        byte[] resolve(String kid);
    }

    public static String encode(DeviceCookieData data, String realm, String kid, byte[] rawKey) {
        try {
            ObjectNode root = MAPPER.createObjectNode();
            root.put("v", 1);
            ArrayNode a = root.putArray("a");
            for (DeviceCookieData.Account acc : data.accounts()) {
                ArrayNode e = a.addArray();
                e.add(acc.sessionId());
                e.add(acc.method().id());
            }
            ObjectNode b = root.putObject("b");
            data.bindings().forEach(b::put);
            String payload = B64.encodeToString(MAPPER.writeValueAsBytes(root));
            return kid + "." + payload + "." + mac(rawKey, realm, kid, payload);
        } catch (Exception e) {
            throw new IllegalStateException("Could not encode device cookie", e);
        }
    }

    /**
     * @return the parsed data, or null if the cookie is absent, malformed, signed with an
     *         unknown key, or the signature does not verify.
     */
    public static DeviceCookieData decode(String cookie, String realm, KeyResolver keys) {
        if (cookie == null || cookie.isEmpty() || cookie.length() > MAX_COOKIE_LENGTH) return null;
        try {
            String[] parts = cookie.split("\\.", -1);
            if (parts.length != 3) return null;
            String kid = parts[0];
            String payload = parts[1];
            byte[] rawKey = keys.resolve(kid);
            if (rawKey == null) return null;
            byte[] expected = B64D.decode(mac(rawKey, realm, kid, payload));
            byte[] actual = B64D.decode(parts[2]);
            if (!MessageDigest.isEqual(expected, actual)) return null;

            JsonNode root = MAPPER.readTree(B64D.decode(payload));
            if (root.path("v").asInt() != 1) return null;
            DeviceCookieData data = new DeviceCookieData();
            for (JsonNode e : root.path("a")) {
                AuthMethod m = AuthMethod.fromId(e.path(1).asText());
                String sid = e.path(0).asText(null);
                if (m != null && sid != null && !sid.isEmpty()) data.addAccount(sid, m);
            }
            root.path("b").fields().forEachRemaining(en -> data.bind(en.getKey(), en.getValue().asText()));
            return data;
        } catch (Exception e) {
            return null;
        }
    }

    private static String mac(byte[] rawKey, String realm, String kid, String payload) throws GeneralSecurityException {
        byte[] derived = hmac(rawKey, CONTEXT);
        byte[] sig = hmac(derived, (realm + "." + kid + "." + payload).getBytes(StandardCharsets.UTF_8));
        return B64.encodeToString(sig);
    }

    private static byte[] hmac(byte[] key, byte[] data) throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        return mac.doFinal(data);
    }
}
