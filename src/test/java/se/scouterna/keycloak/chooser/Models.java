package se.scouterna.keycloak.chooser;

import org.keycloak.models.UserModel;
import org.keycloak.models.UserSessionModel;

import java.lang.reflect.Proxy;
import java.util.List;
import java.util.Map;

/** Just enough of Keycloak's user and session models for the pure logic of the chooser: only what the code under test reads. */
final class Models {

    private Models() {}

    static UserModel user(String id, String username, boolean enabled, Map<String, List<String>> attributes) {
        return (UserModel) Proxy.newProxyInstance(Models.class.getClassLoader(), new Class<?>[] {UserModel.class}, (proxy, m, args) -> switch (m.getName()) {
            case "getId" -> id;
            case "getUsername" -> username;
            case "isEnabled" -> enabled;
            case "getFirstName" -> attributes.getOrDefault("firstName", List.of()).stream().findFirst().orElse(null);
            case "getLastName" -> attributes.getOrDefault("lastName", List.of()).stream().findFirst().orElse(null);
            case "getEmail" -> attributes.getOrDefault("email", List.of()).stream().findFirst().orElse(null);
            case "getFirstAttribute" -> attributes.getOrDefault((String) args[0], List.of()).stream().findFirst().orElse(null);
            case "hashCode" -> id.hashCode();
            case "equals" -> proxy == args[0];
            case "toString" -> username;
            default -> throw new UnsupportedOperationException(m.getName());
        });
    }

    static UserModel member(String id, String memberNo) {
        return user(id, memberNo + "@scoutnet", true, Map.of("scoutnet_member_no", List.of(memberNo),
            "firstName", List.of("Fia"), "lastName", List.of("Fixtur"), "email", List.of("Fia." + memberNo + "@example.test")));
    }

    /** A session whose login was completed. */
    static UserSessionModel session(String id, UserModel user) {
        return session(id, user, "1700000000");
    }

    /** A session of a login that stopped before the end (consent, a required action). */
    static UserSessionModel unfinished(String id, UserModel user) {
        return session(id, user, null);
    }

    private static UserSessionModel session(String id, UserModel user, String authTime) {
        return noted(id, user, authTime == null ? Map.of() : Map.of("AUTH_TIME", authTime));
    }

    private static UserSessionModel noted(String id, UserModel user, Map<String, String> notes) {
        return (UserSessionModel) Proxy.newProxyInstance(Models.class.getClassLoader(), new Class<?>[] {UserSessionModel.class}, (proxy, m, args) -> switch (m.getName()) {
            case "getId" -> id;
            case "getUser" -> user;
            case "getNote" -> notes.get((String) args[0]);
            case "hashCode" -> id.hashCode();
            case "equals" -> proxy == args[0];
            case "toString" -> id;
            default -> throw new UnsupportedOperationException(m.getName());
        });
    }
}
