package se.scouterna.keycloak.chooser;

import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import org.jboss.logging.Logger;
import org.keycloak.constants.AdapterConstants;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.AuthenticationProcessor;
import org.keycloak.authentication.Authenticator;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.protocol.oidc.OIDCLoginProtocol;
import org.keycloak.protocol.saml.SamlProtocol;
import org.keycloak.services.managers.AuthenticationManager;
import org.keycloak.sessions.AuthenticationSessionModel;
import se.scouterna.keycloak.ScoutnetCookieAuthenticator;

import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * The account chooser step of the "ScoutID login" browser flow.
 *
 * It never trusts KEYCLOAK_IDENTITY (that cookie only means "last used account"; the one exception is adopting a session
 * that cookie already vouches for, {@link DeviceCookieStore#adoptIdentitySession}). It reads the signed ScoutID device cookie,
 * builds the {@link AccountList}, applies the {@link AccountSelector} rules and attaches the chosen account's own Keycloak
 * user session with {@code context.attachUserSession(...)}, so tokens, refresh, mappers and consent work as for any login.
 *
 * Everything that needs the password (a new account, an expired account, an account Scoutnet no longer accepts, a request
 * that demands a new authentication such as max_age) falls through to {@link ScoutidPasswordAuthenticator} with
 * {@code context.attempted()}.
 */
public class AccountChooserAuthenticator implements Authenticator {

    private static final Logger log = Logger.getLogger(AccountChooserAuthenticator.class);

    /** Form fields and values of the theme's account-chooser page (src/login/multiAccount.ts in the theme). */
    static final String FIELD_SELECTED_ACCOUNT = "selectedAccount";
    static final String FIELD_ACTION = "action";
    static final String ACTION_ADD = "add";
    static final String ACTION_REMOVE = "remove";
    /** "Ta bort ett konto": the chooser with a remove button per account, until "Klar". */
    static final String ACTION_MANAGE = "manage";
    static final String ACTION_DONE = "done";

    /** Auth note: the password form was opened from the chooser, so it offers a way back. */
    static final String NOTE_FROM_CHOOSER = "scoutid.from.chooser";
    /** Auth note: login name to prefill on the password form (an expired account was chosen). */
    static final String NOTE_PREFILL_USERNAME = "scoutid.prefill.username";
    /** Auth note: tick "remember me" on the prefilled password form: the account's login was remembered. */
    static final String NOTE_PREFILL_REMEMBER = "scoutid.prefill.remember";

    private static final Set<String> WARNED_CLIENTS = ConcurrentHashMap.newKeySet();

    private final ScoutnetCookieAuthenticator refresher = new ScoutnetCookieAuthenticator();
    private final DeviceCookieKeys keys;

    AccountChooserAuthenticator(DeviceCookieKeys keys) {
        this.keys = keys;
    }

    /**
     * Everything one request needs: the device cookie and the account list built from it. The cookie is written once per
     * request, by {@link #save}, however many steps changed the data.
     */
    private static final class State {
        final DeviceCookieStore store;
        final DeviceCookieData data;
        final AccountList list;
        private boolean dirty;

        private State(DeviceCookieStore store, DeviceCookieData data, AccountList list, boolean dirty) {
            this.store = store;
            this.data = data;
            this.list = list;
            this.dirty = dirty;
        }

        AccountList.Entry byKey(String key) {
            return list.entries.stream().filter(e -> e.key().equals(key)).findFirst().orElse(null);
        }

        /** A cookie signed with a previous key is rewritten with the active one. */
        static State load(AuthenticationFlowContext context, DeviceCookieKeys keys) {
            KeycloakSession session = context.getSession();
            DeviceCookieStore store = new DeviceCookieStore(session, context.getRealm(), keys);
            DeviceCookieData data = store.read();
            boolean rekey = store.signedWithOldKey(data);
            boolean adopted = store.adoptIdentitySession(data);
            AccountList list = AccountList.build(AccountList.Env.of(session, context.getRealm()), data);
            list.hintedFirst(context.getAuthenticationSession().getClientNote(OIDCLoginProtocol.LOGIN_HINT_PARAM));
            return new State(store, data, list, list.changed || adopted || rekey);
        }

        void changed() {
            dirty = true;
        }

        void save() {
            if (dirty) store.write(data);
            dirty = false;
        }
    }

    // ------------------------------------------------------------------ authenticate

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        if (!keys.configured()) {
            log.errorf("%s is not set: nobody can log in", DeviceCookieKeys.ACTIVE);
            context.failure(AuthenticationFlowError.INTERNAL_ERROR);
            return;
        }
        warnIfNotTopLevel(context);
        State s = State.load(context, keys);
        respond(context, s);
        s.save();
    }

    /**
     * {@link ScoutidCookieProvider} hides KEYCLOAK_IDENTITY at the authorization request only if this authenticator is a
     * direct step of the client's browser flow. Nested in a subflow, the root authentication session inherits the id of some
     * other account's session, and consent or required actions of a later request can fail ("different user"). Say so once
     * per client rather than fail mysteriously.
     */
    private static void warnIfNotTopLevel(AuthenticationFlowContext context) {
        ClientModel client = context.getAuthenticationSession().getClient();
        if (ScoutidCookieProvider.hasTopLevelChooser(context.getRealm(), client) || !WARNED_CLIENTS.add(client.getClientId())) return;
        log.warnf("Client %s reaches the account chooser through a nested flow; the chooser must be a top-level step of its "
            + "browser flow, or consent and required actions can fail when the browser holds several accounts", client.getClientId());
    }

    /** Applies the selection rules to this request and answers: attach, page, or on to the password form. */
    private void respond(AuthenticationFlowContext context, State s) {
        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        String prompt = prompt(context);
        String loginHint = authSession.getClientNote(OIDCLoginProtocol.LOGIN_HINT_PARAM);
        String clientId = authSession.getClient().getClientId();

        // login_hint is a client note for both protocols (SamlService puts the Subject NameID of a request there).
        List<AccountSelector.Candidate> candidates = s.list.entries.stream()
            .map(e -> new AccountSelector.Candidate(e.id(), e.live(), AccountList.matchesHint(e.user(), loginHint))).toList();
        AccountSelector.Decision d = AccountSelector.decide(candidates, s.data.bindings().get(clientId), prompt,
            loginHint != null && !loginHint.isBlank());
        log.debugf("chooser: client=%s prompt=%s decision=%s accounts=%d", clientId, prompt, d.outcome(), candidates.size());

        switch (d.outcome()) {
            case SILENT, PASSWORD -> attachOrPassword(context, s, s.list.byUserId(d.userId()), false);
            case CHOOSER -> {
                // kc_idp_hint names the login method: with nothing but signed out accounts to choose, it wins
                if (idpHinted(authSession, prompt) && candidates.stream().noneMatch(AccountSelector.Candidate::live)) context.attempted();
                else context.challenge(page(context, s, false));
            }
            case LOGIN -> context.attempted();
            case ACCOUNT_SELECTION_REQUIRED -> {
                // SAML has no such error: on to the password form, which Keycloak turns into NoPassive without showing it
                if (SamlProtocol.LOGIN_PROTOCOL.equals(authSession.getProtocol())) {
                    context.attempted();
                    return;
                }
                context.getEvent().error("account_selection_required");
                // Throwing an AuthenticationFlowException does not work: DefaultAuthenticationFlow swallows exceptions of
                // ALTERNATIVE executions and moves on to the password form, which then yields login_required. Keycloak turns a
                // challenge into login_required under prompt=none unless FORWARDED_PASSIVE_LOGIN is set, in which case the
                // challenge response goes to the browser as it is.
                authSession.setAuthNote(AuthenticationProcessor.FORWARDED_PASSIVE_LOGIN, "true");
                context.forceChallenge(ChooserPage.accountSelectionRequired(context));
            }
        }
    }

    /**
     * What the request demands, in OIDC's words: the {@code prompt} parameter, or for a SAML client {@code none} for
     * IsPassive and {@code login} for ForceAuthn (which Keycloak keeps as a client note).
     */
    private static String prompt(AuthenticationFlowContext context) {
        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        if (!SamlProtocol.LOGIN_PROTOCOL.equals(authSession.getProtocol())) {
            return authSession.getClientNote(OIDCLoginProtocol.PROMPT_PARAM);
        }
        String passive = SamlRequests.isPassive(context.getHttpRequest()) ? "none" : "";
        boolean force = SamlProtocol.SAML_FORCEAUTHN_REQUIREMENT.equals(authSession.getClientNote(SamlProtocol.SAML_LOGIN_REQUEST_FORCEAUTHN));
        return force ? passive + " login" : passive;
    }

    private static boolean idpHinted(AuthenticationSessionModel authSession, String prompt) {
        String hint = authSession.getClientNote(AdapterConstants.KC_IDP_HINT);
        return hint != null && !hint.isBlank() && (prompt == null || !prompt.contains("select_account"));
    }

    private static Response page(AuthenticationFlowContext context, State s, boolean removeMode) {
        return ChooserPage.render(context, s.list.entries, removeMode);
    }

    /** The chooser again, never a silent login: removing one account must not log the user in as another. */
    private static void chooser(AuthenticationFlowContext context, State s, boolean removeMode) {
        if (s.list.entries.isEmpty()) context.attempted();
        else context.challenge(page(context, s, removeMode));
    }

    // ------------------------------------------------------------------ action

    @Override
    public void action(AuthenticationFlowContext context) {
        MultivaluedMap<String, String> form = context.getHttpRequest().getDecodedFormParameters();
        String action = form.getFirst(FIELD_ACTION);
        State s = State.load(context, keys);
        AccountList.Entry chosen = s.byKey(form.getFirst(FIELD_SELECTED_ACCOUNT));

        if (ACTION_ADD.equals(action)) {
            // "Använd ett annat konto": the password form. Existing sessions stay untouched.
            context.getAuthenticationSession().setAuthNote(NOTE_FROM_CHOOSER, "true");
            context.attempted();
        } else if (ACTION_MANAGE.equals(action)) {
            chooser(context, s, true);
        } else if (ACTION_DONE.equals(action)) {
            chooser(context, s, false);
        } else if (ACTION_REMOVE.equals(action) && chosen != null) {
            remove(context, s, chosen);
        } else if (chosen != null) {
            attachOrPassword(context, s, chosen, true);
        } else {
            respond(context, s); // unknown action: show the page again
        }
        s.save();
    }

    /** "Ta bort från den här enheten": ends every session of the account that is still alive and forgets the account. */
    private void remove(AuthenticationFlowContext context, State s, AccountList.Entry e) {
        s.data.account(e.id()).allSessionIds().forEach(id -> Sessions.end(context.getSession(), context.getRealm(), id));
        s.data.remove(e.id());
        s.changed();
        s.list.entries.remove(e); // the request still carries the old cookie
        chooser(context, s, true);
    }

    // ------------------------------------------------------------------ attach

    /**
     * Attaches the account's session to this login. An expired account, one whose Scoutnet data cannot be refreshed
     * (the stored token is gone or rejected), and any account when the request demands a new authentication, goes to the
     * password form with its member number prefilled.
     *
     * @param picked the user picked the account on the chooser, so the password form offers a way back to it
     */
    private void attachOrPassword(AuthenticationFlowContext context, State s, AccountList.Entry e, boolean picked) {
        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        if (e.live() && !ScoutnetCookieAuthenticator.requireReauthentication(context, e.userSession()) && refresh(context, e)) {
            attach(context, s, e);
            return;
        }
        if (e.live() && e.userSession().isRememberMe()) authSession.setAuthNote(NOTE_PREFILL_REMEMBER, "true");
        if (picked) authSession.setAuthNote(NOTE_FROM_CHOOSER, "true");
        authSession.setAuthNote(NOTE_PREFILL_USERNAME, AccountList.loginName(e.user()));
        context.attempted();
    }

    private boolean refresh(AuthenticationFlowContext context, AccountList.Entry e) {
        return refresher.refreshProfileIfNeeded(context, e.user(), e.userSession().isRememberMe(), UUID.randomUUID().toString().substring(0, 8));
    }

    private void attach(AuthenticationFlowContext context, State s, AccountList.Entry e) {
        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        UserModel user = e.user();
        // Marks a login that did not check credentials; Keycloak (AuthenticatorUtil.isSSOAuthentication) wants the user id here.
        authSession.setAuthNote(AuthenticationManager.SSO_AUTH, user.getId());
        authSession.setAuthNote(ScoutidCookieProvider.NOTE_ATTACHED_SESSION, e.userSession().getId());
        context.setUser(user);
        context.attachUserSession(e.userSession());
        s.data.bind(authSession.getClient().getClientId(), user.getId());
        s.changed();
        context.success();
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
