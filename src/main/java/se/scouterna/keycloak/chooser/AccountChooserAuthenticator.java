package se.scouterna.keycloak.chooser;

import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import org.jboss.logging.Logger;
import org.keycloak.OAuth2Constants;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationProcessor;
import org.keycloak.authentication.Authenticator;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.protocol.oidc.OIDCLoginProtocol;
import org.keycloak.services.managers.AuthenticationManager;
import org.keycloak.sessions.AuthenticationSessionModel;
import se.scouterna.keycloak.ScoutnetCookieAuthenticator;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Replaces ScoutnetCookieAuthenticator's role in the multi-account flows.
 *
 * It never looks at KEYCLOAK_IDENTITY (that cookie only means "last used account"). Instead it
 * reads the signed ScoutID device cookie, keeps the sessions that are still alive, applies the
 * method filter ({@link AccountEligibility}), and applies the selection rules
 * ({@link AccountSelector}). The chosen account's own Keycloak user session is attached with
 * {@code context.attachUserSession(...)}, so tokens, refresh and mappers work unchanged.
 *
 * Template data contract: see {@link #buildTemplateData}.
 */
public class AccountChooserAuthenticator implements Authenticator {

    private static final Logger log = Logger.getLogger(AccountChooserAuthenticator.class);
    private static final ObjectMapper JSON = new ObjectMapper();

    public static final String FIELD_ACTION = "scoutid_action";
    public static final String FIELD_ACCOUNT = "scoutid_account";
    public static final String ACTION_SELECT = "select";
    public static final String ACTION_CONTINUE = "continue";
    public static final String ACTION_ADD = "add";
    public static final String ACTION_LOGOUT_ALL = "logout_all";

    public static final String TEMPLATE_CHOOSER = "scoutid-chooser.ftl";
    public static final String TEMPLATE_CONTINUE = "scoutid-continue.ftl";

    /** Session note: how this user session was authenticated (for later mappers). */
    public static final String NOTE_AUTH_METHOD = "scoutid_auth_method";

    private final ScoutnetCookieAuthenticator refresher = new ScoutnetCookieAuthenticator();
    private final AccountEligibility eligibility;

    public AccountChooserAuthenticator() {
        this(AccountEligibility.DEFAULT);
    }

    public AccountChooserAuthenticator(AccountEligibility eligibility) {
        this.eligibility = eligibility;
    }

    private record Live(DeviceCookieData.Account account, UserSessionModel userSession, AccountEligibility.Result eligible) {
        String key() {
            return accountKey(account.sessionId());
        }
    }

    // ------------------------------------------------------------------ authenticate

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        KeycloakSession session = context.getSession();
        RealmModel realm = context.getRealm();
        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        ChooserMode mode = mode(context);

        // prompt and login_hint are stored as client notes by Keycloak's AuthorizationEndpoint.
        String prompt = authSession.getClientNote(OIDCLoginProtocol.PROMPT_PARAM);
        String loginHint = authSession.getClientNote(OIDCLoginProtocol.LOGIN_HINT_PARAM);
        String clientId = authSession.getClient().getClientId();
        log.debugf("chooser: client=%s mode=%s prompt=%s login_hint=%s", clientId, mode, prompt, loginHint);

        DeviceCookieStore store = new DeviceCookieStore(session, realm);
        DeviceCookieData data = store.read();
        List<Live> live = resolveLive(session, realm, data, mode);
        pruneAndSave(store, data, live);

        List<AccountSelector.Candidate> candidates = new ArrayList<>();
        for (Live l : live) {
            candidates.add(new AccountSelector.Candidate(l.account.sessionId(), l.eligible.eligible(),
                matchesHint(l.userSession.getUser(), loginHint)));
        }
        AccountSelector.Decision d = AccountSelector.decide(candidates, data.bindings().get(clientId), prompt);
        log.debugf("chooser: decision=%s session=%s accounts=%d", d.outcome(), d.sessionId(), live.size());

        switch (d.outcome()) {
            case SILENT -> {
                Live l = live.stream().filter(x -> x.account.sessionId().equals(d.sessionId())).findFirst().orElseThrow();
                if (!attach(context, store, data, l)) {
                    // Stored Scoutnet token no longer works. Phase 1: fall back to the password form.
                    context.attempted();
                }
            }
            case CONTINUE_AS -> {
                Live l = live.stream().filter(x -> x.account.sessionId().equals(d.sessionId())).findFirst().orElseThrow();
                context.challenge(render(context, TEMPLATE_CONTINUE, "continue", mode, live, l.key()));
            }
            case CHOOSER -> {
                String pre = d.preselectedSessionId() == null ? null : accountKey(d.preselectedSessionId());
                context.challenge(render(context, TEMPLATE_CHOOSER, "chooser", mode, live, pre));
            }
            case LOGIN -> context.attempted();
            case ACCOUNT_SELECTION_REQUIRED -> {
                // Throwing an AuthenticationFlowException does NOT work here: DefaultAuthenticationFlow
                // swallows exceptions of ALTERNATIVE executions and moves on to the password form, which
                // then yields login_required. A challenge is turned into login_required by Keycloak's
                // prompt=none handling unless FORWARDED_PASSIVE_LOGIN is set, in which case the
                // challenge response is returned to the browser as is.
                context.getAuthenticationSession().setAuthNote(AuthenticationProcessor.FORWARDED_PASSIVE_LOGIN, "true");
                context.forceChallenge(accountSelectionRequiredResponse(context));
            }
        }
    }

    // ------------------------------------------------------------------ action

    @Override
    public void action(AuthenticationFlowContext context) {
        KeycloakSession session = context.getSession();
        RealmModel realm = context.getRealm();
        ChooserMode mode = mode(context);
        MultivaluedMap<String, String> form = context.getHttpRequest().getDecodedFormParameters();
        String action = form.getFirst(FIELD_ACTION);
        String key = form.getFirst(FIELD_ACCOUNT);

        DeviceCookieStore store = new DeviceCookieStore(session, realm);
        DeviceCookieData data = store.read();
        List<Live> live = resolveLive(session, realm, data, mode);

        if (ACTION_ADD.equals(action)) {
            // "Lägg till konto": go to the password form. Existing sessions stay untouched.
            pruneAndSave(store, data, live);
            context.attempted();
            return;
        }
        if (ACTION_LOGOUT_ALL.equals(action)) {
            for (DeviceCookieData.Account a : new ArrayList<>(data.accounts())) {
                UserSessionModel us = session.sessions().getUserSession(realm, a.sessionId());
                if (us != null) {
                    AuthenticationManager.backchannelLogout(session, us, true);
                }
            }
            data.accounts().clear();
            data.bindings().clear();
            store.write(data);
            new AuthenticationManager().expireIdentityCookie(session);
            context.attempted();
            return;
        }
        if ((ACTION_SELECT.equals(action) || ACTION_CONTINUE.equals(action)) && key != null) {
            Live chosen = live.stream().filter(l -> l.key().equals(key)).findFirst().orElse(null);
            if (chosen != null && chosen.eligible.eligible()) {
                pruneAndSave(store, data, live);
                if (attach(context, store, data, chosen)) return;
                context.attempted(); // token dead: password form
                return;
            }
        }
        // Unknown action or the session died meanwhile: show the page again.
        authenticate(context);
    }

    // ------------------------------------------------------------------ helpers

    private boolean attach(AuthenticationFlowContext context, DeviceCookieStore store, DeviceCookieData data, Live l) {
        UserModel user = l.userSession.getUser();
        String cid = UUID.randomUUID().toString().substring(0, 8);
        if (!refresher.refreshProfileIfNeeded(context, user, l.userSession.isRememberMe(), cid)) return false;

        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        authSession.setAuthNote(AuthenticationManager.SSO_AUTH, "true");
        authSession.setAuthNote(ScoutidCookieProvider.NOTE_KEEP_SESSIONS, "true");
        context.setUser(user);
        context.attachUserSession(l.userSession);

        data.bind(authSession.getClient().getClientId(), l.account.sessionId());
        store.write(data);
        context.success();
        return true;
    }

    private List<Live> resolveLive(KeycloakSession session, RealmModel realm, DeviceCookieData data, ChooserMode mode) {
        List<Live> out = new ArrayList<>();
        for (DeviceCookieData.Account a : data.accounts()) {
            UserSessionModel us = session.sessions().getUserSession(realm, a.sessionId());
            if (us == null || us.getUser() == null || !us.getUser().isEnabled()
                || !AuthenticationManager.isSessionValid(realm, us)) {
                continue;
            }
            out.add(new Live(a, us, eligibility.check(mode, a.method())));
        }
        return out;
    }

    /** Removes dead sessions from the account list and writes the cookie if anything changed. */
    private void pruneAndSave(DeviceCookieStore store, DeviceCookieData data, List<Live> live) {
        List<String> liveIds = live.stream().map(l -> l.account.sessionId()).toList();
        boolean changed = data.accounts().removeIf(a -> !liveIds.contains(a.sessionId()));
        if (changed) store.write(data);
    }

    private Response render(AuthenticationFlowContext context, String template, String view, ChooserMode mode,
                            List<Live> live, String preselectedKey) {
        Map<String, Object> model = buildTemplateData(context, view, mode, live, preselectedKey);
        String json;
        try {
            json = JSON.writeValueAsString(model);
        } catch (Exception e) {
            json = "{}";
        }
        return context.form()
            .setAttribute("scoutid", model)
            .setAttribute("scoutidJson", json)
            .createForm(template);
    }

    /**
     * Data contract for the templates / the Keycloakify theme (FreeMarker attribute {@code scoutid},
     * and the same content as a JSON string in {@code scoutidJson}):
     * <pre>
     * {
     *   "view":          "chooser" | "continue",
     *   "mode":          "self_only" | "account_chooser",
     *   "serviceName":   client display name (falls back to clientId),
     *   "singleAccount": true when exactly one account is shown (the "Fortsätt som" view),
     *   "preselected":   account key to highlight, or null,
     *   "fields":        { "action": "scoutid_action", "account": "scoutid_account",
     *                      "actions": {"select","continue","add","logout_all"} },
     *   "accounts": [ {
     *       "key":              opaque, stable per session; value of the "scoutid_account" field,
     *       "displayName":      "Förnamn Efternamn",
     *       "memberNo":         Scoutnet member number or null,
     *       "primaryGroup":     primary group name or null,
     *       "eligible":         false => render greyed out and do not allow selection,
     *       "ineligibleReason": null | "not_available_here",
     *       "badge":            "signed_in" (password) | "via_eid" | "guardian",
     *       "preselected":      boolean,
     *       "lastUsed":         boolean, true for the account in KEYCLOAK_IDENTITY (informational only)
     *   } ]
     * }
     * </pre>
     * Forms POST to {@code url.loginAction} with {@code scoutid_action} (+ {@code scoutid_account}
     * for select/continue).
     */
    Map<String, Object> buildTemplateData(AuthenticationFlowContext context, String view, ChooserMode mode,
                                          List<Live> live, String preselectedKey) {
        ClientModel client = context.getAuthenticationSession().getClient();
        String lastUsedSid = lastUsedSessionId(context);
        List<Map<String, Object>> accounts = new ArrayList<>();
        for (Live l : live) {
            if ("continue".equals(view) && !l.key().equals(preselectedKey)) continue;
            UserModel u = l.userSession.getUser();
            Map<String, Object> a = new LinkedHashMap<>();
            a.put("key", l.key());
            a.put("displayName", displayName(u));
            a.put("memberNo", u.getFirstAttribute("scoutnet_member_no"));
            a.put("primaryGroup", u.getFirstAttribute("primary_group_name"));
            a.put("eligible", l.eligible.eligible());
            a.put("ineligibleReason", l.eligible.reason());
            a.put("badge", badge(l.account.method()));
            a.put("preselected", l.key().equals(preselectedKey));
            a.put("lastUsed", l.account.sessionId().equals(lastUsedSid));
            accounts.add(a);
        }
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("view", view);
        m.put("mode", mode.id());
        m.put("serviceName", client.getName() != null && !client.getName().isBlank() ? client.getName() : client.getClientId());
        m.put("singleAccount", "continue".equals(view));
        m.put("preselected", preselectedKey);
        Map<String, Object> fields = new LinkedHashMap<>();
        fields.put("action", FIELD_ACTION);
        fields.put("account", FIELD_ACCOUNT);
        fields.put("actions", List.of(ACTION_SELECT, ACTION_CONTINUE, ACTION_ADD, ACTION_LOGOUT_ALL));
        m.put("fields", fields);
        m.put("accounts", accounts);
        return m;
    }

    /** Informational only. Never used for selection. */
    private String lastUsedSessionId(AuthenticationFlowContext context) {
        try {
            AuthenticationManager.AuthResult r = AuthenticationManager.authenticateIdentityCookie(
                context.getSession(), context.getRealm(), true);
            return r == null ? null : r.session().getId();
        } catch (Exception e) {
            return null;
        }
    }

    static String badge(AuthMethod m) {
        return switch (m) {
            case PASSWORD -> "signed_in";
            case BANKID_SELF -> "via_eid";
            case BANKID_GUARDIAN -> "guardian";
        };
    }

    static String displayName(UserModel u) {
        String n = ((u.getFirstName() == null ? "" : u.getFirstName()) + " " + (u.getLastName() == null ? "" : u.getLastName())).trim();
        return n.isEmpty() ? u.getUsername() : n;
    }

    static boolean matchesHint(UserModel u, String hint) {
        if (hint == null || hint.isBlank()) return false;
        String h = hint.trim().toLowerCase(Locale.ROOT);
        String memberNo = u.getFirstAttribute("scoutnet_member_no");
        return h.equals(String.valueOf(u.getUsername()).toLowerCase(Locale.ROOT))
            || (memberNo != null && (h.equals(memberNo) || h.equals(memberNo + "@scoutnet")))
            || (u.getEmail() != null && h.equals(u.getEmail().toLowerCase(Locale.ROOT)));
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
     * OIDC Core 3.1.2.6 error for prompt=none with an ambiguous choice. Keycloak's own prompt=none
     * handling only knows login_required / interaction_required, and discards any challenge a
     * flow returns, so we build the error redirect ourselves and return it as a forced challenge
     * (see the FORWARDED_PASSIVE_LOGIN note in {@link #authenticate}).
     */
    private Response accountSelectionRequiredResponse(AuthenticationFlowContext context) {
        AuthenticationSessionModel as = context.getAuthenticationSession();
        String redirect = as.getRedirectUri();
        String state = as.getClientNote(OIDCLoginProtocol.STATE_PARAM);
        String responseType = as.getClientNote(OIDCLoginProtocol.RESPONSE_TYPE_PARAM);
        String responseMode = as.getClientNote(OIDCLoginProtocol.RESPONSE_MODE_PARAM);
        boolean fragment = "fragment".equals(responseMode)
            || (responseMode == null && responseType != null && !responseType.equals("code") && !responseType.equals("none"));
        StringBuilder q = new StringBuilder();
        q.append("error=account_selection_required");
        q.append("&error_description=").append(java.net.URLEncoder.encode("Multiple accounts available; user must choose", StandardCharsets.UTF_8));
        if (state != null) q.append('&').append(OAuth2Constants.STATE).append('=').append(java.net.URLEncoder.encode(state, StandardCharsets.UTF_8));
        String sep = fragment ? "#" : (redirect.contains("?") ? "&" : "?");
        URI location = URI.create(redirect + sep + q);
        return Response.status(Response.Status.FOUND).location(location).build();
    }

    static ChooserMode mode(AuthenticationFlowContext context) {
        AuthenticatorConfigModel cfg = context.getAuthenticatorConfig();
        if (cfg != null && cfg.getConfig() != null) {
            return ChooserMode.fromId(cfg.getConfig().get(AccountChooserAuthenticatorFactory.CONFIG_MODE));
        }
        return ChooserMode.SELF_ONLY;
    }

    @Override
    public boolean requiresUser() { return false; }
    @Override
    public boolean configuredFor(KeycloakSession session, RealmModel realm, UserModel user) { return true; }
    @Override
    public void setRequiredActions(KeycloakSession session, RealmModel realm, UserModel user) {}
    @Override
    public void close() {}
}
