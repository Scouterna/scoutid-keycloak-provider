package se.scouterna.keycloak.chooser;

import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.services.managers.AuthenticationManager;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;

/**
 * The accounts a browser has used, built from the device cookie: live ones (at least one valid Keycloak session whose login
 * was completed) and expired ones (D35). Accounts whose user no longer exists or is disabled are dropped, and an account whose session has ended (signed
 * out or timed out) is marked expired in the cookie data; {@link #changed} tells the caller to write it.
 */
final class AccountList {

    /** What the list needs from Keycloak. */
    record Env(Function<String, UserModel> user, Function<String, UserSessionModel> liveSession) {
        static Env of(KeycloakSession session, RealmModel realm) {
            return new Env(id -> session.users().getUserById(realm, id), id -> Sessions.live(session, realm, id));
        }
    }

    /**
     * One card: the account's live sessions in this browser, oldest first (none: expired). A session whose login stopped at
     * consent or a required action is not one of them: the password was given, but the login never happened.
     */
    record Entry(UserModel user, List<UserSessionModel> sessions) {
        boolean live() {
            return !sessions.isEmpty();
        }

        /** The session a login attaches: the newest. */
        UserSessionModel userSession() {
            return sessions.get(sessions.size() - 1);
        }

        String id() {
            return user.getId();
        }

        /** Key of the card, posted back as {@code selectedAccount}: the user id, resolved only against the signed cookie. */
        String key() {
            return id();
        }
    }

    final List<Entry> entries = new ArrayList<>();
    boolean changed;

    static AccountList build(Env env, DeviceCookieData data) {
        AccountList list = new AccountList();
        for (DeviceCookieData.Account a : data.accounts()) {
            UserModel user = env.user().apply(a.userId());
            if (user == null || !user.isEnabled()) {
                data.remove(a.userId());
                list.changed = true;
                continue;
            }
            Map<String, UserSessionModel> alive = a.allSessionIds().stream().map(env.liveSession())
                .filter(us -> us != null && us.getUser().getId().equals(a.userId()))
                .collect(Collectors.toMap(UserSessionModel::getId, Function.identity()));
            if (alive.size() != a.allSessionIds().size()) {
                data.retainSessions(a.userId(), alive.keySet());
                list.changed = true;
            }
            list.entries.add(new Entry(user, a.sessionIds().stream().map(alive::get)
                .filter(us -> us != null && us.getNote(AuthenticationManager.AUTH_TIME) != null).toList()));
        }
        return list;
    }

    /** The account a login_hint names comes first on the chooser; the others keep their order. */
    void hintedFirst(String hint) {
        entries.sort(Comparator.comparing(e -> !matchesHint(e.user(), hint)));
    }

    Entry byUserId(String userId) {
        return entries.stream().filter(e -> e.id().equals(userId)).findFirst().orElse(null);
    }

    /**
     * True if the hint (login_hint) names this user: member number, {@code <no>@scoutnet} or username. Not the email address:
     * it is shared and mutable, and a hint must name one account.
     */
    static boolean matchesHint(UserModel u, String hint) {
        if (hint == null || hint.isBlank()) return false;
        String h = hint.trim().toLowerCase(Locale.ROOT);
        String memberNo = u.getFirstAttribute("scoutnet_member_no");
        return h.equals(String.valueOf(u.getUsername()).toLowerCase(Locale.ROOT))
            || (memberNo != null && (h.equals(memberNo) || h.equals(memberNo + "@scoutnet")));
    }

    /** What the user types on the password form: the Scoutnet member number. */
    static String loginName(UserModel u) {
        String memberNo = u.getFirstAttribute("scoutnet_member_no");
        return memberNo != null ? memberNo : u.getUsername();
    }

    static String displayName(UserModel u) {
        String name = ((u.getFirstName() == null ? "" : u.getFirstName()) + " " + (u.getLastName() == null ? "" : u.getLastName())).strip();
        return name.isEmpty() ? u.getUsername() : name;
    }
}
