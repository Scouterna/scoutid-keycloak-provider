package se.scouterna.keycloak.chooser;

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
import se.scouterna.keycloak.ScoutnetTokenCredentialProvider;
import se.scouterna.keycloak.person.Audit;
import se.scouterna.keycloak.person.LinkedAccountsPage;
import se.scouterna.keycloak.person.PersonUsers;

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
 * reads the signed ScoutID device cookie, builds the account list ({@link AccountList}: live member sessions plus
 * the links of live person sessions), applies the method filter ({@link AccountEligibility}), and applies the
 * selection rules ({@link AccountSelector}). The chosen account's own Keycloak user session is attached with
 * {@code context.attachUserSession(...)}, so tokens, refresh and mappers work unchanged. A link that has no session
 * yet gets one when it is chosen ({@link PersonSession#openLinked}).
 *
 * Template data contract: see {@link #render}.
 */
public class AccountChooserAuthenticator implements Authenticator {

    private static final Logger log = Logger.getLogger(AccountChooserAuthenticator.class);

    /** Form fields and values of the theme's account-chooser.ftl (src/login/multiAccount.ts in the theme). */
    public static final String FIELD_SELECTED_ACCOUNT = "selectedAccount";
    public static final String FIELD_ACTION = "action";
    public static final String ACTION_ADD = "add";
    public static final String ACTION_ADD_CHILD = "addChild";
    public static final String ACTION_LOGOUT_ALL = "logoutAll";

    public static final String TEMPLATE = "account-chooser.ftl";

    /** Auth note: the password form was opened from the chooser, so it offers a way back. */
    public static final String NOTE_FROM_CHOOSER = "scoutid.from.chooser";
    /** Auth note: login name to prefill on the password form (account whose token died). */
    public static final String NOTE_RECONNECT_USERNAME = "scoutid.reconnect.username";
    /** Auth note: user id of the person whose linked accounts pages are open. */
    private static final String NOTE_PERSON = "scoutid.page.person";

    private final ScoutnetCookieAuthenticator refresher = new ScoutnetCookieAuthenticator();
    private final AccountEligibility eligibility;

    public AccountChooserAuthenticator() {
        this(AccountEligibility.DEFAULT);
    }

    public AccountChooserAuthenticator(AccountEligibility eligibility) {
        this.eligibility = eligibility;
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
        AccountList list = AccountList.build(session, realm, data, mode, eligibility);
        if (list.changed) store.write(data);

        List<AccountSelector.Candidate> candidates = new ArrayList<>();
        for (AccountList.Entry e : list.entries) {
            candidates.add(new AccountSelector.Candidate(e.id(), e.eligible().eligible(), matchesHint(e.user(), loginHint)));
        }
        AccountSelector.Decision d = AccountSelector.decide(candidates, data.bindings().get(clientId), prompt);
        log.debugf("chooser: decision=%s session=%s accounts=%d", d.outcome(), d.sessionId(), list.entries.size());

        switch (d.outcome()) {
            case SILENT -> {
                AccountList.Entry e = list.byId(d.sessionId());
                if (!attach(context, store, data, e)) {
                    // Stored Scoutnet token no longer works: that account's password form (login_required under prompt=none).
                    authSession.setAuthNote(NOTE_RECONNECT_USERNAME, loginName(e.user()));
                    context.attempted();
                }
            }
            case CONTINUE_AS -> context.challenge(render(context, mode, list, true));
            case CHOOSER -> context.challenge(render(context, mode, list, false));
            // A person with no usable account yet still gets the chooser: it is where "Lägg till barn" lives.
            case LOGIN -> {
                if (list.entries.isEmpty() && canAddChild(mode, list) && !hasPrompt(prompt, "none") && !hasPrompt(prompt, "login")) {
                    context.challenge(render(context, mode, list, false));
                } else {
                    context.attempted();
                }
            }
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

    /** A child can only be used where guardian sessions are accepted, so only those services offer "Lägg till barn". */
    private static boolean canAddChild(ChooserMode mode, AccountList list) {
        return mode == ChooserMode.ACCOUNT_CHOOSER && list.guardianCreator() != null;
    }

    private static boolean hasPrompt(String prompt, String value) {
        return prompt != null && List.of(prompt.trim().toLowerCase(Locale.ROOT).split("\\s+")).contains(value);
    }

    // ------------------------------------------------------------------ action

    @Override
    public void action(AuthenticationFlowContext context) {
        KeycloakSession session = context.getSession();
        RealmModel realm = context.getRealm();
        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        ChooserMode mode = mode(context);
        MultivaluedMap<String, String> form = context.getHttpRequest().getDecodedFormParameters();
        String action = form.getFirst(FIELD_ACTION);
        String key = form.getFirst(FIELD_SELECTED_ACCOUNT);

        DeviceCookieStore store = new DeviceCookieStore(session, realm);
        DeviceCookieData data = store.read();
        AccountList list = AccountList.build(session, realm, data, mode, eligibility);
        if (list.changed) store.write(data);

        if (authSession.getAuthNote(LinkedAccountsPage.NOTE_PAGE) != null) {
            // On one of the linked accounts pages; the person's session and assurance are re-checked on every request.
            PersonSession person = list.guardianCreator(authSession.getAuthNote(NOTE_PERSON));
            if (person != null) {
                context.challenge(LinkedAccountsPage.handle(context, person));
                return;
            }
            authSession.removeAuthNote(LinkedAccountsPage.NOTE_PAGE);
        }

        if (ACTION_ADD.equals(action)) {
            // "Lägg till konto": go to the password form. Existing sessions stay untouched.
            authSession.setAuthNote(NOTE_FROM_CHOOSER, "true");
            context.attempted();
            return;
        }
        if (ACTION_ADD_CHILD.equals(action) && canAddChild(mode, list)) {
            PersonSession person = list.guardianCreator();
            authSession.setAuthNote(NOTE_PERSON, person.user().getId());
            context.challenge(LinkedAccountsPage.show(context, person));
            return;
        }
        if (ACTION_LOGOUT_ALL.equals(action)) {
            // Person sessions are in the list too, so linked sessions end with them.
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
            context.challenge(context.form().createForm("signed-out.ftl"));
            return;
        }
        AccountList.Entry chosen = list.byKey(key);
        if (chosen != null && chosen.eligible().eligible()) {
            if (attach(context, store, data, chosen)) return;
            // Stored token is dead: the same account's password login renews it (and reuses its session).
            authSession.setAuthNote(NOTE_FROM_CHOOSER, "true");
            authSession.setAuthNote(NOTE_RECONNECT_USERNAME, loginName(chosen.user()));
            context.attempted();
            return;
        }
        if (chosen != null && chosen.person() != null) {
            // Only reachable with a forged or stale form post: the page greys these out.
            Audit.log(session, realm, chosen.person().user().getId(), "delegated_session_refused",
                "member_no", String.valueOf(PersonUsers.memberNo(chosen.user())), "relation", relation(chosen.method()), "mode", mode.id());
        }
        // Unknown action or the session died meanwhile: show the page again.
        authenticate(context);
    }

    // ------------------------------------------------------------------ helpers

    /** The stored Scoutnet token is the only thing that can say "reconnect": no token (no remember me) is fine. */
    private boolean usable(AuthenticationFlowContext context, UserModel user, boolean rememberMe) {
        return ScoutnetTokenCredentialProvider.getToken(user) == null
            || refresher.refreshProfileIfNeeded(context, user, rememberMe, UUID.randomUUID().toString().substring(0, 8));
    }

    private boolean attach(AuthenticationFlowContext context, DeviceCookieStore store, DeviceCookieData data, AccountList.Entry e) {
        UserModel user = e.user();
        if (!usable(context, user, e.userSession() != null && e.userSession().isRememberMe())) return false;

        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        KeycloakSession session = context.getSession();
        UserSessionModel us = e.userSession();
        if (us == null) {
            us = e.person().openLinked(session, context.getRealm(), authSession, user, e.method());
            data.addAccount(us.getId(), e.method());
            if (e.method() == AuthMethod.BANKID_GUARDIAN) {
                Audit.log(session, context.getRealm(), e.person().user().getId(), "guardian_session_opened", "member_no", String.valueOf(PersonUsers.memberNo(user)));
            }
        }
        authSession.setAuthNote(AuthenticationManager.SSO_AUTH, "true");
        authSession.setAuthNote(ScoutidCookieProvider.NOTE_KEEP_SESSIONS, "true");
        context.setUser(user);
        context.attachUserSession(us);

        String clientId = authSession.getClient().getClientId();
        String previous = data.bindings().get(clientId);
        if (!us.getId().equals(previous)) {
            Audit.log(session, context.getRealm(), e.person() != null ? e.person().user().getId() : user.getId(), "account_chosen",
                "member_no", String.valueOf(PersonUsers.memberNo(user)), "relation", relation(e.method()), "previous_session", String.valueOf(previous));
        }
        data.bind(clientId, us.getId());
        store.write(data);
        context.success();
        return true;
    }

    private static String relation(AuthMethod method) {
        return method == AuthMethod.BANKID_GUARDIAN ? "guardian" : "self";
    }

    /**
     * Renders the theme page {@code account-chooser.ftl}. Attributes (names and values from the theme's
     * {@code multiAccount.ts}, {@code AccountChooserContext}):
     * <pre>
     * serviceName   client display name (falls back to clientId)
     * mode          "self" | "chooser"
     * singleAccount true: show "Fortsätt som {name}" (the theme checks that exactly one account is eligible)
     * canAddChild   true when a person whose assurance may create guardian links is logged in
     * accounts[]    key (opaque), displayName, memberNo, primaryGroup,
     *               badge "loggedIn" | "eid" | "guardian", eligible, ineligibleReason "notAvailableHere",
     *               needsReconnect (stored Scoutnet token dead: the card leads to that account's password login)
     * </pre>
     * Forms POST to {@code url.loginAction} with {@code selectedAccount} or {@code action}=add|addChild|logoutAll.
     */
    private Response render(AuthenticationFlowContext context, ChooserMode mode, AccountList list, boolean single) {
        ClientModel client = context.getAuthenticationSession().getClient();
        List<Map<String, Object>> accounts = new ArrayList<>();
        boolean needsReconnect = false;
        for (AccountList.Entry e : list.entries) {
            UserModel u = e.user();
            boolean reconnect = e.eligible().eligible() && !usable(context, u, e.userSession() != null && e.userSession().isRememberMe());
            needsReconnect |= reconnect;
            Map<String, Object> a = new LinkedHashMap<>();
            a.put("key", e.key());
            a.put("displayName", PersonUsers.displayName(u));
            a.put("memberNo", PersonUsers.memberNo(u));
            a.put("primaryGroup", u.getFirstAttribute("primary_group_name"));
            a.put("badge", badge(e.method()));
            a.put("eligible", e.eligible().eligible());
            a.put("ineligibleReason", e.eligible().reason());
            a.put("needsReconnect", reconnect);
            accounts.add(a);
        }
        String serviceName = client.getName() != null && !client.getName().isBlank() ? client.getName() : client.getClientId();
        return context.form()
            .setAttribute("serviceName", serviceName)
            .setAttribute("mode", mode == ChooserMode.SELF_ONLY ? "self" : "chooser")
            .setAttribute("singleAccount", single && !needsReconnect)
            .setAttribute("canAddChild", canAddChild(mode, list))
            .setAttribute("accounts", accounts)
            .createForm(TEMPLATE);
    }

    static String badge(AuthMethod m) {
        return switch (m) {
            case PASSWORD -> "loggedIn";
            case BANKID_SELF -> "eid";
            case BANKID_GUARDIAN -> "guardian";
            case PERSON -> throw new IllegalArgumentException("a person session is never shown");
        };
    }

    /** What the user types on the password form: the Scoutnet member number. */
    static String loginName(UserModel u) {
        String memberNo = PersonUsers.memberNo(u);
        return memberNo != null ? memberNo : u.getUsername();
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
