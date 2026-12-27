package se.scouterna.keycloak.chooser;

import jakarta.ws.rs.core.MultivaluedHashMap;
import org.junit.jupiter.api.Test;
import org.keycloak.http.HttpRequest;

import java.io.ByteArrayOutputStream;
import java.io.OutputStream;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.zip.Deflater;
import java.util.zip.DeflaterOutputStream;

import static org.junit.jupiter.api.Assertions.*;

/** The redirect binding is covered end to end (e2e test_saml.py); it needs a real request URI. */
class SamlRequestsTest {

    private static String authnRequest(String attributes) {
        return "<samlp:AuthnRequest xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" ID=\"_1\" Version=\"2.0\" "
            + "IssueInstant=\"2026-01-01T00:00:00Z\" " + attributes + "/>";
    }

    private static HttpRequest post(String samlRequest) {
        MultivaluedHashMap<String, String> form = new MultivaluedHashMap<>();
        if (samlRequest != null) form.putSingle("SAMLRequest", samlRequest);
        return (HttpRequest) Proxy.newProxyInstance(HttpRequest.class.getClassLoader(), new Class<?>[] {HttpRequest.class},
            (proxy, method, args) -> switch (method.getName()) {
                case "getHttpMethod" -> "POST";
                case "getDecodedFormParameters" -> form;
                default -> null;
            });
    }

    private static String encode(String xml) {
        return Base64.getEncoder().encodeToString(xml.getBytes(StandardCharsets.UTF_8));
    }

    @Test
    void isPassiveIsReadFromTheRequest() {
        assertTrue(SamlRequests.isPassive(post(encode(authnRequest("IsPassive=\"true\"")))));
        assertFalse(SamlRequests.isPassive(post(encode(authnRequest("IsPassive=\"false\"")))));
        assertFalse(SamlRequests.isPassive(post(encode(authnRequest("")))));
    }

    @Test
    void whatCannotBeReadIsAnInteractiveLogin() {
        for (String value : new String[] {null, "", "not base64 !", encode("<not xml"), encode("<other/>")}) {
            assertFalse(SamlRequests.isPassive(post(value)), value);
            assertTrue(SamlRequests.authnRequest(post(value)).isEmpty(), value);
        }
    }
}
