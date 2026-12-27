package se.scouterna.keycloak.chooser;

import jakarta.ws.rs.core.Response;
import org.keycloak.OAuth2Constants;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.models.ClientModel;
import org.keycloak.protocol.oidc.OIDCLoginProtocol;
import org.keycloak.protocol.oidc.utils.OIDCRedirectUriBuilder;
import org.keycloak.protocol.oidc.utils.OIDCResponseMode;
import org.keycloak.protocol.oidc.utils.OIDCResponseType;
import org.keycloak.services.Urls;
import org.keycloak.sessions.AuthenticationSessionModel;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

/** What the chooser shows (the theme's {@code account-chooser.ftl}) and what it answers to a silent request it cannot satisfy. */
final class ChooserPage {

    private static final String TEMPLATE = "account-chooser.ftl";
    private static final int SUFFIX_LENGTH = 3;

    private ChooserPage() {}

    /**
     * Renders {@code account-chooser.ftl}. Attributes (names and values of {@code AccountChooserContext} in the theme's
     * {@code src/login/multiAccount.ts}):
     * <pre>
     * serviceName   client display name (falls back to clientId)
     * removeMode    true: a remove button per account and "Klar", instead of choosing
     * accounts[]    key (the user id), displayName, expired; memberNo and primaryGroup only when not expired;
     *               memberNoSuffix only when expired and another card has the same name
     * </pre>
     * A signed out card shows the name only: it stays for months and may be seen by whoever uses the computer next.
     * Two cards with the same name would look identical, so then the last three digits of the member number tell them apart.
     * The page never gets the whole number of a signed out account.
     * Phase 1 has no guardian accounts, so there is nothing else to tell the page. Forms POST to {@code url.loginAction} with
     * {@code selectedAccount} (a row), or {@code action}=add|manage|done, or {@code action}=remove with {@code selectedAccount}.
     */
    static Response render(AuthenticationFlowContext context, List<AccountList.Entry> entries, boolean removeMode) {
        ClientModel client = context.getAuthenticationSession().getClient();
        String serviceName = client.getName() != null && !client.getName().isBlank() ? client.getName() : client.getClientId();
        return context.form()
            .setAttribute("serviceName", serviceName)
            .setAttribute("removeMode", removeMode)
            .setAttribute("accounts", cards(entries))
            .createForm(TEMPLATE);
    }

    /** The cards, in the order of the list: the fields of the theme's {@code ChooserAccount}. */
    static List<Map<String, Object>> cards(List<AccountList.Entry> entries) {
        Map<String, Long> names = entries.stream()
            .collect(Collectors.groupingBy(e -> AccountList.displayName(e.user()), Collectors.counting()));
        List<Map<String, Object>> accounts = new ArrayList<>();
        for (AccountList.Entry e : entries) {
            Map<String, Object> a = new LinkedHashMap<>();
            String name = AccountList.displayName(e.user());
            String memberNo = e.user().getFirstAttribute("scoutnet_member_no");
            a.put("key", e.key());
            a.put("displayName", name);
            if (e.live()) {
                putIfPresent(a, "memberNo", memberNo);
                putIfPresent(a, "primaryGroup", e.user().getFirstAttribute("primary_group_name"));
            } else if (names.get(name) > 1 && memberNo != null && memberNo.length() > SUFFIX_LENGTH) {
                a.put("memberNoSuffix", memberNo.substring(memberNo.length() - SUFFIX_LENGTH));
            }
            a.put("expired", !e.live());
            accounts.add(a);
        }
        return accounts;
    }

    private static void putIfPresent(Map<String, Object> m, String key, String value) {
        if (value != null && !value.isBlank()) m.put(key, value);
    }

    /**
     * OIDC Core 3.1.2.6 error for prompt=none with an ambiguous choice, in the client's response mode. Keycloak's own
     * prompt=none handling only knows login_required / interaction_required and discards any challenge a flow returns, so we
     * build the error response ourselves and return it as a forced challenge (see the FORWARDED_PASSIVE_LOGIN note in
     * {@code AccountChooserAuthenticator#authenticate}).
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
            .addParam(OAuth2Constants.ERROR_DESCRIPTION, "Multiple accounts available; user must choose")
            .addParam(OAuth2Constants.ISSUER, Urls.realmIssuer(context.getUriInfo().getBaseUri(), context.getRealm().getName())); // RFC 9207
        String state = as.getClientNote(OIDCLoginProtocol.STATE_PARAM);
        if (state != null) builder.addParam(OAuth2Constants.STATE, state);
        return builder.build();
    }
}
