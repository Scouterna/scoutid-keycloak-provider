package se.scouterna.keycloak.chooser;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;
import java.util.stream.Stream;

/**
 * Content of the ScoutID device cookie: the accounts this browser has used and the website bindings
 * (client id to user id). It holds opaque Keycloak ids only, no names or other personal data.
 *
 * An account lists the Keycloak sessions it has in this browser (normally one; Keycloak itself opens another one when a
 * consent or required action step needs a session with the id of the login, see docs/multi-account.md). Once none is alive
 * the entry stays with the user id alone (D35, "expired"), so the chooser can still offer it; the name is looked up on the
 * server. Sessions of an earlier browser run that must not be used again are kept apart, only so that "Ta bort" and "Logga ut
 * från alla konton" can still end them. Mutable, not thread-safe (one instance per request).
 */
public final class DeviceCookieData {

    /**
     * @param sessionIds the sessions this browser may use, oldest first; empty for an expired (signed out) account
     * @param endedSessionIds sessions of an earlier browser run that may still be alive: never used, only ended
     */
    public record Account(String userId, List<String> sessionIds, List<String> endedSessionIds) {
        public boolean expired() {
            return sessionIds.isEmpty();
        }

        /** Every session that signing out of the account must end. */
        public List<String> allSessionIds() {
            return Stream.concat(sessionIds.stream(), endedSessionIds.stream()).toList();
        }
    }

    private final List<Account> accounts = new ArrayList<>();
    private final Map<String, String> bindings = new LinkedHashMap<>();
    private String signedWith;
    private String browser;

    /** Hash of the browser-session value the data was written with ({@link DeviceCookieStore}); null if none. */
    public String browser() {
        return browser;
    }

    void browser(String hash) {
        this.browser = hash;
    }

    /** The key id of the cookie this data was read from; null for data that was not read from a cookie. */
    public String signedWith() {
        return signedWith;
    }

    void signedWith(String kid) {
        this.signedWith = kid;
    }

    /** Oldest first. */
    public List<Account> accounts() {
        return List.copyOf(accounts);
    }

    public Map<String, String> bindings() {
        return Map.copyOf(bindings);
    }

    /** Makes the account the newest and its session the newest of its sessions. A null session id adds an expired account. */
    public void add(String userId, String sessionId) {
        Account old = account(userId);
        List<String> ids = new ArrayList<>(old == null ? List.of() : old.sessionIds());
        List<String> ended = new ArrayList<>(old == null ? List.of() : old.endedSessionIds());
        if (sessionId != null) {
            ids.remove(sessionId);
            ids.add(sessionId);
            ended.remove(sessionId);
        }
        accounts.removeIf(a -> a.userId().equals(userId));
        accounts.add(new Account(userId, List.copyOf(ids), List.copyOf(ended)));
    }

    /** Records a session of an earlier browser run. The account must be listed. */
    void addEnded(String userId, String sessionId) {
        accounts.replaceAll(a -> a.userId().equals(userId)
            ? new Account(userId, a.sessionIds(), Stream.concat(a.endedSessionIds().stream(), Stream.of(sessionId)).distinct().toList()) : a);
    }

    /** Keeps only the sessions of the account that are in {@code alive} (none usable: the account is expired). */
    public void retainSessions(String userId, Set<String> alive) {
        accounts.replaceAll(a -> a.userId().equals(userId)
            ? new Account(userId, a.sessionIds().stream().filter(alive::contains).toList(),
                a.endedSessionIds().stream().filter(alive::contains).toList()) : a);
    }

    /** In every account, the sessions that do not pass may only be ended from now on. */
    void endSessionsUnless(Predicate<String> keep) {
        accounts.replaceAll(a -> new Account(a.userId(), a.sessionIds().stream().filter(keep).toList(),
            Stream.concat(a.endedSessionIds().stream(), a.sessionIds().stream().filter(keep.negate())).distinct().toList()));
    }

    /** Removes the account and the bindings that point to it. */
    public void remove(String userId) {
        accounts.removeIf(a -> a.userId().equals(userId));
        bindings.values().removeIf(userId::equals);
    }

    public Account account(String userId) {
        return accounts.stream().filter(a -> a.userId().equals(userId)).findFirst().orElse(null);
    }

    /** Binds the website to the account; a rebound website becomes the newest binding. */
    public void bind(String clientId, String userId) {
        bindings.remove(clientId);
        bindings.put(clientId, userId);
    }

    /** Forgets a session of the account (it was ended). */
    void removeSession(String userId, String sessionId) {
        accounts.replaceAll(a -> a.userId().equals(userId)
            ? new Account(userId, a.sessionIds().stream().filter(id -> !id.equals(sessionId)).toList(),
                a.endedSessionIds().stream().filter(id -> !id.equals(sessionId)).toList()) : a);
    }

    /** Drops the oldest bindings beyond {@code max}. */
    public void capBindings(int max) {
        while (bindings.size() > max) bindings.remove(bindings.keySet().iterator().next());
    }

    public boolean isEmpty() {
        return accounts.isEmpty() && bindings.isEmpty();
    }
}
