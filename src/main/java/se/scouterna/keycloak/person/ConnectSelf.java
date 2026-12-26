package se.scouterna.keycloak.person;

import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.models.UserModel;
import se.scouterna.keycloak.ScoutnetAccountLogin;
import se.scouterna.keycloak.client.dto.AuthResult;

import java.util.UUID;

/**
 * "Connect yourself" (S6, D25, D27): the person types only their Scoutnet password, the username is fixed to the
 * personnummer the e-ID verified. If Scoutnet accepts it, the account it returns is the person's own: a self link.
 * Template contract: theme {@code connect-self.ftl} (src/login/multiAccount.ts).
 */
public final class ConnectSelf {

    /** Auth note: "Inte nu", do not ask again during this login. */
    private static final String NOTE_NOT_NOW = "scoutid.connect.self.not.now";
    private static final ScoutnetAccountLogin LOGIN = new ScoutnetAccountLogin();

    private ConnectSelf() {}

    /** Offered when the person has no self link and has not answered "not a member" or "not now". */
    public static boolean shouldOffer(AuthenticationFlowContext context, UserModel person) {
        return PersonUsers.selfLink(person) == null && !PersonUsers.isNotMember(person)
            && context.getAuthenticationSession().getAuthNote(NOTE_NOT_NOW) == null;
    }

    /** @param error null, "invalidCredentials", "notFound" or "unavailable" */
    public static Response page(AuthenticationFlowContext context, String pnr12, String error) {
        return context.form().setAttribute("maskedPersonnummer", Personnummer.mask(pnr12)).setAttribute("error", error).createForm("connect-self.ftl");
    }

    /** @return null when the person is done with the page (connected, "not a member" or "not now"), else the page to show again. */
    public static Response handle(AuthenticationFlowContext context, UserModel person, String pnr12) {
        MultivaluedMap<String, String> form = context.getHttpRequest().getDecodedFormParameters();
        String action = form.getFirst("action");
        if ("notMember".equals(action)) {
            PersonUsers.setNotMember(person, true);
            return null;
        }
        if ("notNow".equals(action)) {
            context.getAuthenticationSession().setAuthNote(NOTE_NOT_NOW, "true");
            return null;
        }
        String password = form.getFirst("password");
        if (!"connect".equals(action) || password == null || password.isEmpty()) return page(context, pnr12, null);

        ScoutnetAccountLogin.Result r = LOGIN.login(context.getSession(), context.getRealm(), pnr12, password, true,
            context.getUriInfo().getBaseUri().toString(), UUID.randomUUID().toString().substring(0, 8));
        if (r.error() != null) {
            return page(context, pnr12, r.error() == AuthResult.AuthError.INVALID_CREDENTIALS ? "invalidCredentials" : "unavailable");
        }
        String memberNo = PersonUsers.memberNo(r.user());
        UserModel holder = PersonUsers.findBySelfMember(context.getSession(), context.getRealm(), memberNo);
        if (holder != null && !holder.getId().equals(person.getId())) return page(context, pnr12, "notFound"); // one person per member
        PersonUsers.setNotMember(person, false);
        PersonUsers.addLink(context.getSession(), context.getRealm(), person, Link.Type.SELF, memberNo, Link.Source.MANUAL);
        return null;
    }
}
