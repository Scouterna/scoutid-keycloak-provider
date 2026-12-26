package se.scouterna.keycloak.chooser;

import jakarta.ws.rs.core.Response;
import org.keycloak.OAuth2Constants;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.models.ClientModel;
import org.keycloak.models.UserModel;
import org.keycloak.protocol.oidc.OIDCLoginProtocol;
import org.keycloak.protocol.oidc.utils.OIDCRedirectUriBuilder;
import org.keycloak.protocol.oidc.utils.OIDCResponseMode;
import org.keycloak.protocol.oidc.utils.OIDCResponseType;
import org.keycloak.sessions.AuthenticationSessionModel;
import se.scouterna.keycloak.person.LinkPolicy.Assurance;
import se.scouterna.keycloak.person.PersonUsers;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** What the chooser shows (the theme's {@code account-chooser.ftl}) and what it answers to a silent request it cannot satisfy. */
final class ChooserPage {

    private static final String TEMPLATE = "account-chooser.ftl";

    private ChooserPage() {}

    /**
     * Renders {@code account-chooser.ftl}. Attributes (names and values from the theme's {@code multiAccount.ts},
     * {@code AccountChooserContext}):
     * <pre>
     * serviceName   client display name (falls back to clientId)
     * mode          "self" | "chooser"
     * singleAccount true: show "Fortsätt som {name}" (the theme checks that exactly one account is eligible)
     * canAddChild   true when a person whose assurance may create guardian links is logged in
     * accounts[]    key (opaque), displayName, memberNo, primaryGroup,
     *               badge "loggedIn" | "eid" | "guardian", eligible, ineligibleReason "notAvailableHere",
     *               needsReconnect (stored Scoutnet token was rejected: the card leads to that account's password login)
     * </pre>
     * Forms POST to {@code url.loginAction} with {@code selectedAccount} or {@code action}=add|addChild|logoutAll.
     * Never asks Scoutnet: "reconnect" is what an earlier attach noted on the session.
     */
    static Response render(AuthenticationFlowContext context, ChooserMode mode, AccountList list, boolean single, boolean canAddChild) {
        ClientModel client = context.getAuthenticationSession().getClient();
        List<Map<String, Object>> accounts = new ArrayList<>();
        boolean needsReconnect = false;
        for (AccountList.Entry e : list.entries) {
            boolean reconnect = e.eligible() && e.userSession() != null && e.userSession().getNote(SessionNotes.RECONNECT) != null;
            needsReconnect |= reconnect;
            Map<String, Object> a = new LinkedHashMap<>();
            a.put("key", e.key());
            a.put("displayName", PersonUsers.displayName(e.user()));
            a.put("memberNo", PersonUsers.memberNo(e.user()));
            a.put("primaryGroup", e.user().getFirstAttribute("primary_group_name"));
            a.put("badge", badge(e));
            a.put("eligible", e.eligible());
            a.put("ineligibleReason", e.eligible() ? null : AccountEligibility.NOT_AVAILABLE_HERE);
            a.put("needsReconnect", reconnect);
            accounts.add(a);
        }
        String serviceName = client.getName() != null && !client.getName().isBlank() ? client.getName() : client.getClientId();
        return context.form()
            .setAttribute("serviceName", serviceName)
            .setAttribute("mode", mode == ChooserMode.SELF_ONLY ? "self" : "chooser")
            .setAttribute("singleAccount", single && !needsReconnect)
            .setAttribute("canAddChild", canAddChild)
            .setAttribute("accounts", accounts)
            .createForm(TEMPLATE);
    }

    /** What the card says about how this account is reached: the relation, or how the person proved who they are. */
    static String badge(AccountList.Entry e) {
        return switch (e.method()) {
            case LINK_GUARDIAN -> "guardian";
            case LINK_SELF -> e.person().assurance() == Assurance.EID ? "eid" : "loggedIn";
            case PASSWORD -> "loggedIn";
            case PERSON -> throw new IllegalArgumentException("a person session is never shown");
        };
    }

    /** Opaque, stable key for a session id. Not reversible, but resolved only against the signed cookie. */
    static String accountKey(String sessionId) {
        try {
            byte[] h = MessageDigest.getInstance("SHA-256").digest(("scoutid-account:" + sessionId).getBytes(StandardCharsets.UTF_8));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(h).substring(0, 16);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * OIDC Core 3.1.2.6 error for prompt=none with an ambiguous choice, in the client's response mode. Keycloak's own
     * prompt=none handling only knows login_required / interaction_required, and discards any challenge a flow
     * returns, so we build the error response ourselves and return it as a forced challenge (see the
     * FORWARDED_PASSIVE_LOGIN note in {@code AccountChooserAuthenticator#authenticate}).
     */
    static Response accountSelectionRequired(AuthenticationFlowContext context) {
        AuthenticationSessionModel as = context.getAuthenticationSession();
        String responseType = as.getClientNote(OIDCLoginProtocol.RESPONSE_TYPE_PARAM);
        OIDCResponseMode mode = OIDCResponseMode.parse(as.getClientNote(OIDCLoginProtocol.RESPONSE_MODE_PARAM),
            responseType == null ? OIDCResponseType.parse("code") : OIDCResponseType.parse(responseType));
        mode = switch (mode) { // a signed (JWT) response needs a client session that does not exist yet: answer in the plain mode
            case JWT, QUERY_JWT -> OIDCResponseMode.QUERY;
            case FRAGMENT_JWT -> OIDCResponseMode.FRAGMENT;
            case FORM_POST_JWT -> OIDCResponseMode.FORM_POST;
            default -> mode;
        };
        OIDCRedirectUriBuilder builder = OIDCRedirectUriBuilder.fromUri(as.getRedirectUri(), mode, context.getSession(), null)
            .addParam(OAuth2Constants.ERROR, "account_selection_required")
            .addParam(OAuth2Constants.ERROR_DESCRIPTION, "Multiple accounts available; user must choose");
        String state = as.getClientNote(OIDCLoginProtocol.STATE_PARAM);
        if (state != null) builder.addParam(OAuth2Constants.STATE, state);
        return builder.build();
    }
}
