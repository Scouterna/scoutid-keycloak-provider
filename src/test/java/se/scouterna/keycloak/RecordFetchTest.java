package se.scouterna.keycloak;

import org.junit.jupiter.api.Test;
import org.keycloak.models.UserModel;

import java.lang.reflect.Proxy;
import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/** The fetch time written at password login is what the cookie authenticator's throttle reads. */
class RecordFetchTest {

    private static UserModel userBacking(Map<String, String> attrs) {
        return (UserModel) Proxy.newProxyInstance(UserModel.class.getClassLoader(), new Class<?>[]{UserModel.class},
            (proxy, method, args) -> {
                if (method.getName().equals("setSingleAttribute")) { attrs.put((String) args[0], (String) args[1]); return null; }
                if (method.getName().equals("getId")) return "user-id";
                if (method.getName().equals("getFirstAttribute")) return attrs.get((String) args[0]);
                throw new UnsupportedOperationException(method.getName());
            });
    }

    @Test
    void recordedFetchIsFreshForTheCookieThrottle() {
        Map<String, String> attrs = new HashMap<>();
        UserModel user = userBacking(attrs);
        assertTrue(ScoutnetProfileSync.isFetchNeeded(user.getFirstAttribute(ScoutnetProfileSync.LAST_FETCH_ATTRIBUTE), 60));

        long before = System.currentTimeMillis();
        ScoutnetProfileSync.recordFetch(user);

        String stored = attrs.get("scoutnet_last_fetch");
        assertNotNull(stored);
        assertTrue(Long.parseLong(stored) >= before);
        assertFalse(ScoutnetProfileSync.isFetchNeeded(stored, 60));
    }
}
