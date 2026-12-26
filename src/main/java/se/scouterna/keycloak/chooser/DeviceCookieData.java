package se.scouterna.keycloak.chooser;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Content of the ScoutID device cookie: the accounts (user session ids) present in this
 * browser and the website bindings (clientId -> user session id).
 * Contains no personal data: only opaque Keycloak session ids and client ids.
 * Mutable, small, not thread-safe (one instance per request).
 */
public class DeviceCookieData {

    public record Account(String sessionId, AuthMethod method) {}

    private final List<Account> accounts = new ArrayList<>();
    private final Map<String, String> bindings = new LinkedHashMap<>();

    public List<Account> accounts() {
        return accounts;
    }

    public Map<String, String> bindings() {
        return bindings;
    }

    /** Adds the account, or replaces the method if the session is already listed. */
    public void addAccount(String sessionId, AuthMethod method) {
        accounts.removeIf(a -> a.sessionId().equals(sessionId));
        accounts.add(new Account(sessionId, method));
    }

    public void removeAccount(String sessionId) {
        accounts.removeIf(a -> a.sessionId().equals(sessionId));
    }

    /** Binds the website to the account; a rebound website becomes the newest binding. */
    public void bind(String clientId, String sessionId) {
        bindings.remove(clientId);
        bindings.put(clientId, sessionId);
    }

    /** Drops the oldest bindings beyond {@code max}. (Bindings to dead sessions stay until then: they make the chooser show, D7.) */
    public void capBindings(int max) {
        while (bindings.size() > max) bindings.remove(bindings.keySet().iterator().next());
    }

    public boolean isEmpty() {
        return accounts.isEmpty() && bindings.isEmpty();
    }
}
