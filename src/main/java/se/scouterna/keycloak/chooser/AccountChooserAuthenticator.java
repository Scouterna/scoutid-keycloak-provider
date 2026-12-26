package se.scouterna.keycloak.chooser;

import jakarta.ws.rs.core.MultivaluedMap;
import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationProcessor;
import org.keycloak.authentication.Authenticator;
import org.keycloak.models.AuthenticatorConfigModel;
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

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * The account chooser step of the multi-account flows.
 *
 * It never looks at KEYCLOAK_IDENTITY (that cookie only means "last used account"). Instead it reads the signed
 * ScoutID device cookie, builds the account list ({@link AccountList}: live member sessions plus the links of live
 * person sessions), and applies the selection rules ({@link AccountSelector}). The chosen account's own Keycloak user
 * session is attached with {@code context.attachUserSession(...)}, so tokens, refresh and mappers work unchanged. A link
 * that has no session yet gets one when it is chosen ({@link PersonSession#openLinked}).
 *
 * {@link #attach} is the one place a session is attached, and it refuses anything {@link AccountEligibility} does not allow.
 * What is shown: {@link ChooserPage}.
 */
public class AccountChooserAuthenticator implements Authenticator {

    private static final Logger log = Logger.getLogger(AccountChooserAuthenticator.class);

    /** Form fields and values of the theme's account-chooser.ftl (src/login/multiAccount.ts in the theme). */
    public static final String FIELD_SELECTED_ACCOUNT = "selectedAccount";
    public static final String FIELD_ACTION = "action";
    public static final String ACTION_ADD = "add";
    public static final String ACTION_ADD_CHILD = "addChild";
    public static final String ACTION_LOGOUT_ALL = "logoutAll";

    /** Auth note: the password form was opened from the chooser, so it offers a way back. */
    public static final String NOTE_FROM_CHOOSER = "scoutid.from.chooser";
    /** Auth note: login name to prefill on the password form (account whose token died). */
    public static final String NOTE_RECONNECT_USERNAME = "scoutid.reconnect.username";
    /** Auth note: user id of the person whose linked accounts pages are open. */
    private static final String NOTE_PERSON = "scoutid.page.person";
    /** The client scope that guarantees {@code scoutid_relation} and {@code act} in the tokens. */
    static final String DELEGATION_SCOPE = "scoutid-delegation";

    private final ScoutnetCookieAuthenticator refresher = new ScoutnetCookieAuthenticator();

    private enum Attach { ATTACHED, RECONNECT, REFUSED }

    /** Everything one request needs: the effective mode, the device cookie and the account list built from it. */
    private record State(ChooserMode mode, DeviceCookieStore store, DeviceCookieData data, AccountList list) {
        static State load(AuthenticationFlowContext context) {
            DeviceCookieStore store = new DeviceCookieStore(context.getSession(), context.getRealm());
            DeviceCookieData data = store.read();
            ChooserMode mode = AccountChooserAuthenticator.mode(context);
            AccountList list = AccountList.build(AccountList.Env.of(context.getSession(), context.getRealm()), data, mode);
            if (list.changed) store.write(data);
            return new State(mode, store, data, list);
        }

        /** A child can only be used where guardian sessions are accepted, so only those services offer "Lägg till barn". */
        boolean canAddChild() {
            return mode == ChooserMode.ACCOUNT_CHOOSER && list.guardianCreator(null) != null;
        }
    }

    // ------------------------------------------------------------------ authenticate

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        // prompt and login_hint are stored as client notes by Keycloak's AuthorizationEndpoint.
        String prompt = authSession.getClientNote(OIDCLoginProtocol.PROMPT_PARAM);
        String loginHint = authSession.getClientNote(OIDCLoginProtocol.LOGIN_HINT_PARAM);
        State s = State.load(context);

        List<AccountSelector.Candidate> candidates = new ArrayList<>();
        for (AccountList.Entry e : s.list.entries) {
            candidates.add(new AccountSelector.Candidate(e.id(), e.eligible(), matchesHint(e.user(), loginHint)));
        }
        AccountSelector.Decision d = AccountSelector.decide(candidates, s.data.bindings().get(authSession.getClient().getClientId()), prompt);
        log.debugf("chooser: client=%s mode=%s prompt=%s decision=%s accounts=%d", authSession.getClient().getClientId(), s.mode, prompt, d.outcome(), s.list.entries.size());

        switch (d.outcome()) {
            case SILENT -> {
                AccountList.Entry e = s.list.byId(d.sessionId());
                if (attach(context, s, e) != Attach.ATTACHED) {
                    // Stored Scoutnet token no longer works: that account's password form (login_required under prompt=none).
                    authSession.setAuthNote(NOTE_RECONNECT_USERNAME, loginName(e.user()));
                    context.attempted();
                }
            }
            case CONTINUE_AS -> context.challenge(ChooserPage.render(context, s.mode, s.list, true, s.canAddChild()));
            case CHOOSER -> context.challenge(ChooserPage.render(context, s.mode, s.list, false, s.canAddChild()));
            // A person with no usable account yet still gets the chooser: it is where "Lägg till barn" lives.
            case LOGIN -> {
                if (s.list.entries.isEmpty() && s.canAddChild() && !hasPrompt(prompt, "none") && !hasPrompt(prompt, "login")) {
                    context.challenge(ChooserPage.render(context, s.mode, s.list, false, true));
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
                authSession.setAuthNote(AuthenticationProcessor.FORWARDED_PASSIVE_LOGIN, "true");
                context.forceChallenge(ChooserPage.accountSelectionRequired(context));
            }
        }
    }

    private static boolean hasPrompt(String prompt, String value) {
        return prompt != null && List.of(prompt.trim().toLowerCase(Locale.ROOT).split("\\s+")).contains(value);
    }

    // ------------------------------------------------------------------ action

    @Override
    public void action(AuthenticationFlowContext context) {
        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        MultivaluedMap<String, String> form = context.getHttpRequest().getDecodedFormParameters();
        String action = form.getFirst(FIELD_ACTION);
        State s = State.load(context);

        if (authSession.getAuthNote(LinkedAccountsPage.NOTE_PAGE) != null) {
            // On one of the linked accounts pages; the person's session and assurance are re-checked on every request.
            PersonSession person = s.list.guardianCreator(authSession.getAuthNote(NOTE_PERSON));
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
        } else if (ACTION_ADD_CHILD.equals(action) && s.canAddChild()) {
            PersonSession person = s.list.guardianCreator(null);
            authSession.setAuthNote(NOTE_PERSON, person.user().getId());
            context.challenge(LinkedAccountsPage.show(context, person));
        } else if (ACTION_LOGOUT_ALL.equals(action)) {
            logoutAll(context, s);
        } else if (s.list.byKey(form.getFirst(FIELD_SELECTED_ACCOUNT)) instanceof AccountList.Entry chosen) {
            switch (attach(context, s, chosen)) {
                case ATTACHED -> { }
                case RECONNECT -> {
                    // Stored token is dead: the same account's password login renews it (and reuses its session).
                    authSession.setAuthNote(NOTE_FROM_CHOOSER, "true");
                    authSession.setAuthNote(NOTE_RECONNECT_USERNAME, loginName(chosen.user()));
                    context.attempted();
                }
                case REFUSED -> authenticate(context); // a forged or stale post: the page greys these out
            }
        } else {
            authenticate(context); // unknown action, or the session died meanwhile: show the page again
        }
    }

    /** Ends every account session in this browser. Person sessions are in the cookie too, so linked sessions end with them. */
    private static void logoutAll(AuthenticationFlowContext context, State s) {
        KeycloakSession session = context.getSession();
        for (DeviceCookieData.Account a : List.copyOf(s.data.accounts())) {
            UserSessionModel us = session.sessions().getUserSession(context.getRealm(), a.sessionId());
            if (us != null) Sessions.end(session, us);
        }
        s.data.accounts().clear();
        s.data.bindings().clear();
        s.store.write(s.data);
        new AuthenticationManager().expireIdentityCookie(session);
        context.challenge(context.form().createForm("signed-out.ftl"));
    }

    // ------------------------------------------------------------------ attach

    /**
     * Attaches the account's session to this login (opening it first if it is a link not used yet).
     * REFUSED: not eligible for this service (audited when it was reached through a person). RECONNECT: Scoutnet refused
     * the stored token (and the refresh); the account is flagged so the chooser shows it as "reconnect" without asking again.
     * An outage at Scoutnet is neither: the session is kept and used as it is.
     */
    private Attach attach(AuthenticationFlowContext context, State s, AccountList.Entry e) {
        KeycloakSession session = context.getSession();
        RealmModel realm = context.getRealm();
        UserModel user = e.user();
        if (!e.eligible()) {
            if (e.person() != null) {
                Audit.log(session, realm, e.person().user().getId(), "delegated_session_refused",
                    "member_no", String.valueOf(PersonUsers.memberNo(user)), "relation", relation(e.method()), "mode", s.mode.id());
            }
            return Attach.REFUSED;
        }
        if (ScoutnetTokenCredentialProvider.getToken(user) != null) {
            boolean rememberMe = e.userSession() != null && e.userSession().isRememberMe();
            boolean rejected = refresher.refreshProfileIfNeeded(context, user, rememberMe, Audit.correlationId())
                == ScoutnetCookieAuthenticator.Refresh.REJECTED;
            if (e.userSession() != null) {
                if (rejected) e.userSession().setNote(SessionNotes.RECONNECT, "true");
                else e.userSession().removeNote(SessionNotes.RECONNECT);
            }
            if (rejected) return Attach.RECONNECT;
        }

        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        UserSessionModel us = e.userSession();
        if (us == null) {
            us = e.person().openLinked(session, realm, authSession, user, e.method());
            s.data.addAccount(us.getId(), e.method());
            if (e.method() == AuthMethod.LINK_GUARDIAN) {
                Audit.log(session, realm, e.person().user().getId(), "guardian_session_opened", "member_no", String.valueOf(PersonUsers.memberNo(user)));
            }
        }
        authSession.setAuthNote(AuthenticationManager.SSO_AUTH, "true");
        authSession.setAuthNote(ScoutidCookieProvider.NOTE_KEEP_SESSIONS, "true");
        if (e.method() == AuthMethod.LINK_GUARDIAN) authSession.setAuthNote(ScoutidCookieProvider.NOTE_GUARDIAN, "true");
        context.setUser(user);
        context.attachUserSession(us);

        String clientId = authSession.getClient().getClientId();
        String previous = s.data.bindings().get(clientId);
        if (!us.getId().equals(previous)) {
            Audit.log(session, realm, e.person() != null ? e.person().user().getId() : user.getId(), "account_chosen",
                "member_no", String.valueOf(PersonUsers.memberNo(user)), "relation", relation(e.method()), "previous_session", String.valueOf(previous));
        }
        s.data.bind(clientId, us.getId());
        s.store.write(s.data);
        context.success();
        return Attach.ATTACHED;
    }

    private static String relation(AuthMethod method) {
        return method == AuthMethod.LINK_GUARDIAN ? "guardian" : "self";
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

    /**
     * The mode of the flow's config, but never account_chooser for a client without the {@value #DELEGATION_SCOPE} scope:
     * without it a guardian session would give the service a token that looks like the child's own (no {@code act}, no
     * {@code scoutid_relation}), so such a client is treated as self only.
     */
    static ChooserMode mode(AuthenticationFlowContext context) {
        AuthenticatorConfigModel cfg = context.getAuthenticatorConfig();
        ChooserMode mode = cfg == null || cfg.getConfig() == null ? ChooserMode.SELF_ONLY
            : ChooserMode.fromId(cfg.getConfig().get(AccountChooserAuthenticatorFactory.CONFIG_MODE));
        var client = context.getAuthenticationSession().getClient();
        if (mode == ChooserMode.ACCOUNT_CHOOSER && !client.getClientScopes(true).containsKey(DELEGATION_SCOPE)) {
            log.warnf("Client %s uses the account chooser but has no default scope %s: guardian accounts are not offered to it", client.getClientId(), DELEGATION_SCOPE);
            return ChooserMode.SELF_ONLY;
        }
        return mode;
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
