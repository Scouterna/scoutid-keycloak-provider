package se.scouterna.keycloak.chooser;

import jakarta.ws.rs.core.MultivaluedHashMap;
import jakarta.ws.rs.core.MultivaluedMap;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.models.utils.KeycloakModelUtils;
import org.keycloak.services.managers.AuthenticationManager;
import org.keycloak.sessions.AuthenticationSessionModel;
import se.scouterna.keycloak.ScoutnetAuthenticator;
import se.scouterna.keycloak.person.Link;
import se.scouterna.keycloak.person.LinkPolicy.Assurance;
import se.scouterna.keycloak.person.PersonUsers;
import se.scouterna.keycloak.person.Personnummer;

/**
 * The Scoutnet password form for the multi-account flows ("Lägg till konto" and first login).
 *
 * Why a subclass: when the password step succeeds without an attached session, Keycloak's
 * {@code AuthenticationProcessor.attachSession} looks up a user session with the id of the root
 * authentication session. In a browser that already has a session, the authorization endpoint
 * re-creates the root auth session with the id of the SSO session from KEYCLOAK_IDENTITY, so
 * Keycloak finds that session, sees a different user and fails with "different user already
 * authenticated" (Errors.DIFFERENT_USER_AUTHENTICATED). We avoid it by creating a brand new
 * user session ourselves, with a random id, and attaching it before success().
 *
 * If the account already has a live password session in the device cookie, that session is reused.
 */
public class ScoutidPasswordAuthenticator extends ScoutnetAuthenticator {

    /**
     * Opened from the chooser ("Lägg till konto", or an account whose token died): offers a way back
     * (the theme's {@code addAccountBackUrl} on login.ftl) and prefills the account to renew.
     */
    @Override
    protected LoginFormsProvider loginForm(AuthenticationFlowContext context) {
        LoginFormsProvider form = super.loginForm(context);
        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        if ("true".equals(authSession.getAuthNote(AccountChooserAuthenticator.NOTE_FROM_CHOOSER))) {
            form.setAttribute("addAccountBackUrl", FlowRestart.url(context));
        }
        String username = authSession.getAuthNote(AccountChooserAuthenticator.NOTE_RECONNECT_USERNAME);
        if (username != null) {
            MultivaluedMap<String, String> prefill = new MultivaluedHashMap<>();
            prefill.putSingle("username", username);
            form.setFormData(prefill);
        }
        return form;
    }

    @Override
    protected void onCredentialsAccepted(AuthenticationFlowContext context, UserModel user, boolean rememberMe) {
        KeycloakSession session = context.getSession();
        RealmModel realm = context.getRealm();
        AuthenticationSessionModel authSession = context.getAuthenticationSession();

        DeviceCookieStore store = new DeviceCookieStore(session, realm);
        DeviceCookieData data = store.read();

        UserSessionModel target = null;
        for (DeviceCookieData.Account a : data.accounts()) {
            UserSessionModel us = session.sessions().getUserSession(realm, a.sessionId());
            if (a.method() == AuthMethod.PASSWORD && us != null && us.getUser() != null && us.getUser().getId().equals(user.getId())
                && AuthenticationManager.isSessionValid(realm, us)) {
                target = us;
                break;
            }
        }
        if (target == null) {
            UserSessionModel.SessionPersistenceState persistence = UserSessionModel.SessionPersistenceState.fromString(
                authSession.getClientNote(AuthenticationManager.USER_SESSION_PERSISTENT_STATE));
            target = session.sessions().createUserSession(
                KeycloakModelUtils.generateId(), realm, user, user.getUsername(),
                context.getConnection().getRemoteHost(), authSession.getProtocol(),
                rememberMe, null, null, persistence);
            target.setNote(SessionNotes.AUTH_METHOD, AuthMethod.PASSWORD.id());
        }
        authSession.setAuthNote(ScoutidCookieProvider.NOTE_KEEP_SESSIONS, "true");
        context.attachUserSession(target);

        // Drop dead entries, then register this account and bind the website to it.
        data.accounts().removeIf(a -> {
            UserSessionModel us = session.sessions().getUserSession(realm, a.sessionId());
            return us == null || !AuthenticationManager.isSessionValid(realm, us);
        });
        data.addAccount(target.getId(), AuthMethod.PASSWORD);
        data.bind(authSession.getClient().getClientId(), target.getId());
        actAsPerson(context, data, user);
        store.write(data);
    }

    /**
     * D31: a ScoutID password login can also act as the person. (a) The account is some person's self link:
     * that person. (b) The username was a personnummer: Scoutnet only accepts the member's own, so the person of
     * that personnummer is found or created and linked to this account (D25). Assurance: scoutnet-password.
     */
    private void actAsPerson(AuthenticationFlowContext context, DeviceCookieData data, UserModel member) {
        KeycloakSession session = context.getSession();
        RealmModel realm = context.getRealm();
        String memberNo = PersonUsers.memberNo(member);
        String pnr = Personnummer.normalize(context.getHttpRequest().getDecodedFormParameters().getFirst("username"));
        UserModel person = pnr != null ? PersonUsers.findOrCreate(session, realm, pnr) : PersonUsers.findBySelfMember(session, realm, memberNo);
        if (person == null) return;
        if (pnr != null) {
            PersonUsers.setName(person, member.getFirstName(), member.getLastName());
            if (PersonUsers.link(person, memberNo) == null) PersonUsers.addLink(session, realm, person, Link.Type.SELF, memberNo, Link.Source.MANUAL);
        }
        PersonSession.open(session, realm, data, person, Assurance.SCOUTNET_PASSWORD, context.getAuthenticationSession());
    }
}
