package se.scouterna.keycloak.chooser;

import org.keycloak.models.UserModel;
import org.keycloak.models.UserSessionModel;

import java.lang.reflect.Proxy;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** Just enough of Keycloak's user and session models for the pure logic of the chooser: only what the code under test reads. */
final class Models {

    private Models() {}

    static UserModel user(String id, String username, Map<String, List<String>> attributes) {
        return (UserModel) Proxy.newProxyInstance(Models.class.getClassLoader(), new Class<?>[] {UserModel.class}, (proxy, m, args) -> switch (m.getName()) {
            case "getId" -> id;
            case "getUsername" -> username;
            case "isEnabled" -> true;
            case "getFirstAttribute" -> attributes.getOrDefault((String) args[0], List.of()).stream().findFirst().orElse(null);
            case "getAttributeStream" -> attributes.getOrDefault((String) args[0], List.of()).stream();
            case "hashCode" -> id.hashCode();
            case "equals" -> proxy == args[0];
            case "toString" -> username;
            default -> throw new UnsupportedOperationException(m.getName());
        });
    }

    /** A person user with these links (encoded values of the scoutid_link attribute). */
    static UserModel person(String id, String... links) {
        return user(id, "p-" + id + "@eid", Map.of("scoutid_link", List.of(links)));
    }

    static UserModel member(String id, String memberNo) {
        return user(id, memberNo + "@scoutnet", Map.of("scoutnet_member_no", List.of(memberNo)));
    }

    static UserSessionModel session(String id, UserModel user, String... notes) {
        Map<String, String> n = new HashMap<>();
        for (int i = 0; i + 1 < notes.length; i += 2) n.put(notes[i], notes[i + 1]);
        return (UserSessionModel) Proxy.newProxyInstance(Models.class.getClassLoader(), new Class<?>[] {UserSessionModel.class}, (proxy, m, args) -> switch (m.getName()) {
            case "getId" -> id;
            case "getUser" -> user;
            case "getNote" -> n.get((String) args[0]);
            case "setNote" -> n.put((String) args[0], (String) args[1]);
            case "removeNote" -> n.remove((String) args[0]);
            case "hashCode" -> id.hashCode();
            case "equals" -> proxy == args[0];
            case "toString" -> id;
            default -> throw new UnsupportedOperationException(m.getName());
        });
    }
}
