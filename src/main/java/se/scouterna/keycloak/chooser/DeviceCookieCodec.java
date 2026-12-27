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
 * Serialises and signs the device cookie. Pure JDK and Jackson, no Keycloak classes.
 *
 * Wire format: {@code <kid>.<base64url(json)>.<base64url(hmac)>} where
 * {@code hmac = HMAC-SHA256(key, realm + "." + kid + "." + base64url(json))}. The realm name is part of the MAC input so a
 * cookie cannot be replayed against another realm. The kid selects the key, so a rotated key keeps verifying old cookies
 * while the previous secret is still configured ({@link DeviceCookieKeys}).
 *
 * JSON: {@code {"v":1,"a":[["userId","sessionId",...],...],"b":{"clientId":"userId"},"s":"hash"}}; an account without session
 * ids is expired, an id written as {@code "~id"} may only be ended, {@code s} is {@link DeviceCookieData#browser()}. Unknown
 * fields are ignored.
 */
public final class DeviceCookieCodec {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Base64.Encoder B64 = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder B64D = Base64.getUrlDecoder();
    /** A hostile cookie must not make us parse megabytes of JSON. */
    static final int MAX_COOKIE_LENGTH = 8192;

    /** Marks a session id of {@link DeviceCookieData.Account#endedSessionIds()}. */
    private static final String ENDED = "~";

    private DeviceCookieCodec() {}

    @FunctionalInterface
    public interface KeyResolver {
        /** @return the key for this key id, or null if unknown (for example rotated away). */
        byte[] resolve(String kid);
    }

    public static String encode(DeviceCookieData data, String realm, String kid, byte[] key) {
        try {
            ObjectNode root = MAPPER.createObjectNode();
            root.put("v", 1);
            ArrayNode a = root.putArray("a");
            for (DeviceCookieData.Account acc : data.accounts()) {
                ArrayNode e = a.addArray().add(acc.userId());
                acc.sessionIds().forEach(e::add);
                acc.endedSessionIds().forEach(id -> e.add(ENDED + id));
            }
            ObjectNode b = root.putObject("b");
            data.bindings().forEach(b::put);
            if (data.browser() != null) root.put("s", data.browser());
            String payload = B64.encodeToString(MAPPER.writeValueAsBytes(root));
            return kid + "." + payload + "." + B64.encodeToString(mac(key, realm, kid, payload));
        } catch (Exception e) {
            throw new IllegalStateException("Could not encode the device cookie", e);
        }
    }

    /** @return the data, or null if the cookie is absent, malformed, signed with an unknown key or not signed by us. */
    public static DeviceCookieData decode(String cookie, String realm, KeyResolver keys) {
        if (cookie == null || cookie.isEmpty() || cookie.length() > MAX_COOKIE_LENGTH) return null;
        try {
            String[] parts = cookie.split("\\.", -1);
            if (parts.length != 3) return null;
            byte[] key = keys.resolve(parts[0]);
            if (key == null) return null;
            if (!MessageDigest.isEqual(mac(key, realm, parts[0], parts[1]), B64D.decode(parts[2]))) return null;

            JsonNode root = MAPPER.readTree(B64D.decode(parts[1]));
            if (root.path("v").asInt() != 1) return null;
            DeviceCookieData data = new DeviceCookieData();
            data.signedWith(parts[0]);
            data.browser(root.path("s").asText(null));
            for (JsonNode e : root.path("a")) {
                String userId = e.path(0).asText("");
                if (userId.isEmpty()) continue;
                data.add(userId, null);
                for (int i = 1; i < e.size(); i++) {
                    String id = e.path(i).asText();
                    if (id.startsWith(ENDED)) data.addEnded(userId, id.substring(ENDED.length()));
                    else data.add(userId, id);
                }
            }
            root.path("b").fields().forEachRemaining(en -> data.bind(en.getKey(), en.getValue().asText()));
            return data;
        } catch (Exception e) {
            return null;
        }
    }

    private static byte[] mac(byte[] key, String realm, String kid, String payload) throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        return mac.doFinal((realm + "." + kid + "." + payload).getBytes(StandardCharsets.UTF_8));
    }
}
