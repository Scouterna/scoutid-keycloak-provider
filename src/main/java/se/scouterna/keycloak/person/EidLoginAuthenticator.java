package se.scouterna.keycloak.person;

import jakarta.ws.rs.core.Response;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.authenticators.broker.util.PostBrokerLoginConstants;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.services.messages.Messages;
import org.keycloak.sessions.AuthenticationSessionModel;
import se.scouterna.keycloak.chooser.DeviceCookieData;
import se.scouterna.keycloak.chooser.DeviceCookieStore;
import se.scouterna.keycloak.chooser.FlowRestart;
import se.scouterna.keycloak.chooser.PersonSession;

import java.net.URI;
import java.util.List;

/**
 * Post-broker-login step for e-ID providers. Runs after every e-ID login, with the person user as {@code context.getUser()}
 * and the verified personnummer in the brokered context. It does NOT finish the login as the person (the person is never
 * offered to services, D24). Instead it: refreshes the name, syncs links from Scoutnet if enabled (D14) and shows what was
 * found, offers "connect yourself" (S6), opens the person session in the device cookie, and restarts the browser flow,
 * where the account chooser offers the person's linked accounts.
 */
public class EidLoginAuthenticator implements Authenticator {

    /** Auth notes of this login. A restart of the flow clears them. */
    private static final String NOTE_SYNCED = "scoutid.eid.synced";
    private static final String NOTE_FOUND = "scoutid.eid.found";

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        proceed(context);
    }

    @Override
    public void action(AuthenticationFlowContext context) {
        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        if ("confirm".equals(context.getHttpRequest().getDecodedFormParameters().getFirst("action"))) {
            authSession.removeAuthNote(NOTE_FOUND);
        } else if (authSession.getAuthNote(NOTE_FOUND) == null) {
            EidIdentity eid = identity(context);
            Response again = eid == null ? null : ConnectSelf.handle(context, context.getUser(), eid.personnummer());
            if (again != null) {
                context.challenge(again);
                return;
            }
        }
        proceed(context);
    }

    private void proceed(AuthenticationFlowContext context) {
        KeycloakSession session = context.getSession();
        RealmModel realm = context.getRealm();
        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        UserModel person = context.getUser();
        EidIdentity eid = identity(context);
        if (eid == null || person == null || !PersonUsers.hasPersonnummer(realm, person, eid.personnummer())) {
            context.failureChallenge(AuthenticationFlowError.IDENTITY_PROVIDER_ERROR,
                context.form().setError(Messages.IDENTITY_PROVIDER_UNEXPECTED_ERROR).createErrorPage(Response.Status.BAD_REQUEST));
            return;
        }

        if (authSession.getAuthNote(NOTE_SYNCED) == null) {
            authSession.setAuthNote(NOTE_SYNCED, "true");
            PersonUsers.setName(person, eid.firstName(), eid.lastName());
            if (scoutnetLinksEnabled(context)) {
                List<Link> added = LinkSync.run(session, realm, person, eid.personnummer(), new ScoutnetLinkSource(), Audit.correlationId());
                if (!added.isEmpty()) {
                    authSession.setAuthNote(NOTE_FOUND, String.join(",", added.stream().map(Link::memberNo).toList()));
                }
            }
        }
        String found = authSession.getAuthNote(NOTE_FOUND);
        if (found != null) {
            context.challenge(foundPage(context, person, List.of(found.split(","))));
        } else if (ConnectSelf.shouldOffer(context, person)) {
            context.challenge(ConnectSelf.page(context, eid.personnummer(), null));
        } else {
            DeviceCookieStore store = new DeviceCookieStore(session, realm);
            DeviceCookieData data = store.read();
            PersonSession.open(session, realm, data, person, LinkPolicy.Assurance.EID, authSession);
            store.write(data);
            context.forceChallenge(Response.status(Response.Status.FOUND).location(URI.create(FlowRestart.url(context))).build());
        }
    }

    private static EidIdentity identity(AuthenticationFlowContext context) {
        return EidIdentity.read(context.getSession(), context.getAuthenticationSession(), PostBrokerLoginConstants.PBL_BROKERED_IDENTITY_CONTEXT);
    }

    private static boolean scoutnetLinksEnabled(AuthenticationFlowContext context) {
        AuthenticatorConfigModel cfg = context.getAuthenticatorConfig();
        return cfg != null && cfg.getConfig() != null && "true".equals(cfg.getConfig().get(EidLoginAuthenticatorFactory.CONFIG_SCOUTNET_LINKS));
    }

    /** Template contract: theme {@code linked-accounts-found.ftl}. */
    private static Response foundPage(AuthenticationFlowContext context, UserModel person, List<String> memberNos) {
        var links = memberNos.stream().map(no -> PersonUsers.link(person, no)).filter(l -> l != null)
            .map(l -> PersonUsers.linkView(context.getSession(), context.getRealm(), l)).toList();
        return context.form().setAttribute("links", links).createForm("linked-accounts-found.ftl");
    }

    @Override public boolean requiresUser() { return true; }
    @Override public boolean configuredFor(KeycloakSession session, RealmModel realm, UserModel user) { return true; }
    @Override public void setRequiredActions(KeycloakSession session, RealmModel realm, UserModel user) {}
    @Override public void close() {}
}
