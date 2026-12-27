package se.scouterna.keycloak.chooser;

import jakarta.ws.rs.core.MultivaluedMap;
import org.keycloak.dom.saml.v2.protocol.AuthnRequestType;
import org.keycloak.http.HttpRequest;
import org.keycloak.saml.SAMLRequestParser;
import org.keycloak.saml.common.constants.GeneralConstants;
import org.keycloak.saml.processing.api.util.DeflateUtil;
import org.keycloak.saml.processing.core.saml.v2.common.SAMLDocumentHolder;

import java.util.Optional;

/**
 * The SAML AuthnRequest of the current HTTP request, read with the parser Keycloak's SamlService uses. Keycloak passes
 * {@code IsPassive} on to nobody: a passive request is run through the authenticators like any other, so they have to
 * read it here. A request that cannot be read counts as none, so the login is an interactive one. The signature is not
 * checked here: Keycloak has done that, if the client requires it, before any authenticator runs.
 */
final class SamlRequests {

    private SamlRequests() {}

    /** Redirect binding (GET, deflated) or POST binding (form). */
    static Optional<AuthnRequestType> authnRequest(HttpRequest request) {
        try {
            boolean redirect = "GET".equalsIgnoreCase(request.getHttpMethod());
            MultivaluedMap<String, String> params = redirect ? request.getUri().getQueryParameters() : request.getDecodedFormParameters();
            String encoded = params.getFirst(GeneralConstants.SAML_REQUEST_KEY);
            if (encoded == null) return Optional.empty();
            SAMLDocumentHolder document = redirect
                ? SAMLRequestParser.parseRequestRedirectBinding(encoded, DeflateUtil.DEFAULT_MAX_INFLATING_SIZE)
                : SAMLRequestParser.parseRequestPostBinding(encoded);
            return document != null && document.getSamlObject() instanceof AuthnRequestType authn ? Optional.of(authn) : Optional.empty();
        } catch (RuntimeException e) {
            return Optional.empty();
        }
    }

    static boolean isPassive(HttpRequest request) {
        return authnRequest(request).map(r -> Boolean.TRUE.equals(r.isIsPassive())).orElse(false);
    }
}
