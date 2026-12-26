package se.scouterna.keycloak.person;

import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.models.UserModel;
import se.scouterna.keycloak.ScoutnetAccountLogin;
import se.scouterna.keycloak.chooser.FlowRestart;
import se.scouterna.keycloak.chooser.PersonSession;
import se.scouterna.keycloak.client.dto.AuthResult;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * "Mina kopplade konton" (S4) and "Lägg till barn" (S4, F11): list, remove, and connect a child with the child's own
 * Scoutnet credentials (the manual guardian link). Template contract: theme {@code linked-accounts.ftl}.
 * Only reachable for a person whose assurance may create guardian links ({@link LinkPolicy}); the caller checks.
 */
public final class LinkedAccountsPage {

    /** Auth note: which page is open, "linked" (S4) or "self" (S6). Set while the person is on these pages; the chooser routes form posts here. */
    public static final String NOTE_PAGE = "scoutid.page";
    /** Auth note: the personnummer the person typed as a child's username when it was their own (offered as "connect yourself"). */
    public static final String NOTE_OWN_PNR = "scoutid.own.pnr";

    private static final ScoutnetAccountLogin LOGIN = new ScoutnetAccountLogin();

    private LinkedAccountsPage() {}

    /** @param infoKey "justLinked" or "justRemoved" (with {@code infoName}), or null */
    private static Response render(AuthenticationFlowContext context, UserModel person, String childUsername, String error, String infoKey, String infoName) {
        List<Map<String, Object>> links = PersonUsers.links(person).stream().map(l -> {
            UserModel member = PersonUsers.member(context.getSession(), context.getRealm(), l.memberNo());
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", l.memberNo());
            m.put("displayName", member == null ? l.memberNo() : PersonUsers.displayName(member));
            m.put("memberNo", l.memberNo());
            m.put("type", l.type().name().toLowerCase());
            m.put("source", l.source().name().toLowerCase());
            m.put("linkedAt", l.created().toString());
            return m;
        }).toList();
        var form = context.form().setAttribute("links", links).setAttribute("backUrl", FlowRestart.url(context));
        if (error != null) form.setAttribute("connectChildError", error).setAttribute("childUsername", childUsername);
        if (infoKey != null) form.setAttribute(infoKey, infoName);
        context.getAuthenticationSession().setAuthNote(NOTE_PAGE, "linked");
        return form.createForm("linked-accounts.ftl");
    }

    public static Response show(AuthenticationFlowContext context, PersonSession person) {
        return render(context, person.user(), null, null, null, null);
    }

    public static Response handle(AuthenticationFlowContext context, PersonSession person) {
        String pnr = context.getAuthenticationSession().getAuthNote(NOTE_OWN_PNR);
        if ("self".equals(context.getAuthenticationSession().getAuthNote(NOTE_PAGE))) {
            Response again = ConnectSelf.handle(context, person.user(), pnr);
            if (again != null) return again;
            context.getAuthenticationSession().removeAuthNote(NOTE_OWN_PNR);
            Link self = PersonUsers.selfLink(person.user());
            UserModel member = self == null ? null : PersonUsers.member(context.getSession(), context.getRealm(), self.memberNo());
            return render(context, person.user(), null, null, "justLinked", member == null ? null : PersonUsers.displayName(member));
        }
        MultivaluedMap<String, String> form = context.getHttpRequest().getDecodedFormParameters();
        String action = form.getFirst("action");
        if ("connectSelf".equals(action) && pnr != null) {
            context.getAuthenticationSession().setAuthNote(NOTE_PAGE, "self");
            return ConnectSelf.page(context, pnr, null);
        }
        if ("unlink".equals(action)) return unlink(context, person, form.getFirst("linkId"));
        if ("connectChild".equals(action)) return connectChild(context, person, form.getFirst("childUsername"), form.getFirst("childPassword"));
        return show(context, person);
    }

    private static Response unlink(AuthenticationFlowContext context, PersonSession person, String linkId) {
        Link link = linkId == null ? null : PersonUsers.link(person.user(), linkId);
        if (link == null) return show(context, person);
        UserModel member = PersonUsers.member(context.getSession(), context.getRealm(), link.memberNo());
        PersonUsers.removeLink(context.getSession(), context.getRealm(), person.user(), link);
        return render(context, person.user(), null, null, "justRemoved", member == null ? link.memberNo() : PersonUsers.displayName(member));
    }

    /** S4 safety nets: own personnummer, own account, already linked. Then the guardian link and the child's token (F11). */
    private static Response connectChild(AuthenticationFlowContext context, PersonSession person, String username, String password) {
        username = username == null ? "" : username.trim();
        if (username.isEmpty() || password == null || password.isEmpty()) return render(context, person.user(), username, "invalidCredentials", null, null);
        String pnr = Personnummer.normalize(username);
        if (pnr != null && PersonUsers.hasPersonnummer(context.getRealm(), person.user(), pnr)) {
            if (PersonUsers.selfLink(person.user()) != null) return render(context, person.user(), username, "ownAccount", null, null);
            context.getAuthenticationSession().setAuthNote(NOTE_OWN_PNR, pnr);
            return render(context, person.user(), username, "ownPersonnummer", null, null);
        }
        ScoutnetAccountLogin.Result r = LOGIN.login(context.getSession(), context.getRealm(), username, password, true,
            context.getUriInfo().getBaseUri().toString(), UUID.randomUUID().toString().substring(0, 8));
        if (r.error() != null) {
            return render(context, person.user(), username, r.error() == AuthResult.AuthError.INVALID_CREDENTIALS ? "invalidCredentials" : "unavailable", null, null);
        }
        String memberNo = PersonUsers.memberNo(r.user());
        Link self = PersonUsers.selfLink(person.user());
        if (self != null && self.memberNo().equals(memberNo)) return render(context, person.user(), username, "ownAccount", null, null);
        if (PersonUsers.link(person.user(), memberNo) != null) return render(context, person.user(), username, "alreadyLinked", null, null);
        PersonUsers.addLink(context.getSession(), context.getRealm(), person.user(), Link.Type.GUARDIAN, memberNo, Link.Source.MANUAL);
        return render(context, person.user(), null, null, "justLinked", PersonUsers.displayName(r.user()));
    }
}
