package se.scouterna.keycloak;

import org.junit.jupiter.api.Test;

import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;

class ScoutnetGateTest {

    private final AtomicLong now = new AtomicLong();
    private final ScoutnetGate gate = new ScoutnetGate(1, now::get);
    private final AtomicInteger fetches = new AtomicInteger();

    private String fetch(String user, String answer) {
        return gate.call(user, () -> {
            fetches.incrementAndGet();
            return answer;
        }, "down"::equals, "not asked");
    }

    @Test
    void anUnavailableScoutnetIsNotAskedAboutTheSameUserForAWhile() {
        assertEquals("down", fetch("a", "down"));
        assertEquals("not asked", fetch("a", "ok"));
        assertEquals("ok", fetch("b", "ok"), "other users are asked about");
        now.addAndGet(ScoutnetGate.BACKOFF.toNanos());
        assertEquals("ok", fetch("a", "ok"));
        assertEquals("ok", fetch("a", "ok"));
        assertEquals(4, fetches.get());
    }

    @Test
    void aPasswordLoginEndsTheBackoff() {
        fetch("a", "down");
        gate.forget("a");
        assertEquals("ok", fetch("a", "ok"));
    }

    @Test
    void onlySoManyFetchesRunAtOnce() {
        String inner = gate.call("a", () -> fetch("b", "ok"), "down"::equals, "not asked");
        assertEquals("not asked", inner);
        assertEquals("ok", fetch("b", "ok"), "the permit is returned, and b was not marked");
    }
}
