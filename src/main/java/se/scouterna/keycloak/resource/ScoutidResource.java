package se.scouterna.keycloak.resource;

import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.FormParam;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.services.messages.Messages;
import org.keycloak.services.util.ResolveRelative;
import se.scouterna.keycloak.chooser.DeviceCookieKeys;
import se.scouterna.keycloak.chooser.LogoutAll;

import java.util.Map;

/**
 * ScoutID's own endpoints under {@code /realms/<realm>/scoutid/}:
 * {@code GET version} ({@code {"version":"1.2.3"}}, for release and staging checks) and {@code POST logout-all}
 * ({@link LogoutAll}).
 */
public class ScoutidResource {

    private final KeycloakSession session;
    private final String version;
    private final DeviceCookieKeys keys;

    ScoutidResource(KeycloakSession session, String version, DeviceCookieKeys keys) {
        this.session = session;
        this.version = version;
        this.keys = keys;
    }

    @GET
    @Path("version")
    @Produces(MediaType.APPLICATION_JSON)
    public Map<String, String> version() {
        return Map.of("version", version);
    }

    /** Answers with the {@code signed-out.ftl} page, linking back to the service the logout page was shown for. */
    @POST
    @Path("logout-all")
    @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
    @Produces(MediaType.TEXT_HTML)
    public Response logoutAll(@FormParam("token") String token, @FormParam("client_id") String clientId) {
        LoginFormsProvider forms = session.getProvider(LoginFormsProvider.class);
        if (!new LogoutAll(session, keys).run(token)) {
            return forms.setError(Messages.EXPIRED_CODE).createErrorPage(Response.Status.BAD_REQUEST);
        }
        ClientModel client = clientId == null ? null : session.getContext().getRealm().getClientByClientId(clientId);
        if (client != null && client.getBaseUrl() != null && !client.getBaseUrl().isBlank()) {
            forms.setAttribute("backUrl", ResolveRelative.resolveRelativeUri(session, client.getRootUrl(), client.getBaseUrl()));
        }
        return forms.createForm("signed-out.ftl");
    }
}
