package se.scouterna.keycloak.chooser;

import jakarta.ws.rs.core.Response;
import org.keycloak.forms.login.freemarker.FreeMarkerLoginFormsProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.UserModel;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Adds two things to Keycloak's pages, for a browser that holds several accounts. The consent page does not say whose consent
 * it asks for, so it gets {@code scoutidAccount} ({@code displayName}, {@code memberNo} if there is one) for the user of the
 * authentication session. The logout confirmation page logs out one account, so it gets {@code scoutidLogoutAll}
 * ({@code action}, {@code token}) to offer {@link LogoutAll}.
 */
public class ScoutidLoginFormsProvider extends FreeMarkerLoginFormsProvider {

    private final DeviceCookieKeys keys;

    ScoutidLoginFormsProvider(KeycloakSession session, DeviceCookieKeys keys) {
        super(session);
        this.keys = keys;
    }

    @Override
    public Response createLogoutConfirmPage() {
        String token = new LogoutAll(session, keys).token();
        if (token != null) {
            String action = session.getContext().getUri().getBaseUriBuilder()
                .path("realms").path(session.getContext().getRealm().getName()).path("scoutid/logout-all").build().toString();
            setAttribute("scoutidLogoutAll", Map.of("action", action, "token", token));
        }
        return super.createLogoutConfirmPage();
    }

    @Override
    public Response createOAuthGrant() {
        UserModel user = authenticationSession == null ? null : authenticationSession.getAuthenticatedUser();
        if (user != null) setAttribute("scoutidAccount", account(user));
        return super.createOAuthGrant();
    }

    static Map<String, Object> account(UserModel user) {
        Map<String, Object> a = new LinkedHashMap<>();
        a.put("displayName", AccountList.displayName(user));
        String memberNo = user.getFirstAttribute("scoutnet_member_no");
        if (memberNo != null && !memberNo.isBlank()) a.put("memberNo", memberNo);
        return a;
    }
}
