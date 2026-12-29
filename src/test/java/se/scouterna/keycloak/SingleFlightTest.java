package se.scouterna.keycloak;

import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Predicate;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class SingleFlightTest {

    private static SingleFlight<String> flight(Predicate<String> shared) {
        return new SingleFlight<>(shared, Duration.ofSeconds(5), "gave up");
    }

    /** Runs a task that is still busy while {@code waiters} more callers arrive; returns how often it ran. */
    private static int runs(SingleFlight<String> flight, String result, int waiters) throws Exception {
        AtomicInteger runs = new AtomicInteger();
        CountDownLatch release = new CountDownLatch(1);
        var pool = Executors.newFixedThreadPool(waiters + 1);
        try {
            List<Future<String>> calls = new ArrayList<>();
            for (int i = 0; i <= waiters; i++) {
                calls.add(pool.submit(() -> flight.run("user", () -> {
                    runs.incrementAndGet();
                    try {
                        release.await();
                    } catch (InterruptedException e) {
                        throw new IllegalStateException(e);
                    }
                    return result;
                })));
            }
            Thread.sleep(200); // let them all arrive
            release.countDown();
            for (Future<String> call : calls) assertEquals(result, call.get(5, TimeUnit.SECONDS));
            return runs.get();
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void waitersTakeASharedResultOrRunTheirOwnTask() throws Exception {
        assertEquals(1, runs(flight("down"::equals), "down", 4));
        assertEquals(5, runs(flight("down"::equals), "fresh", 4));
    }

    @Test
    void aFailedOrHangingTaskDoesNotBlockTheKey() throws Exception {
        SingleFlight<String> flight = flight(r -> true);
        assertThrows(IllegalStateException.class, () -> flight.run("user", () -> {
            throw new IllegalStateException("boom");
        }));
        assertEquals("ok", flight.run("user", () -> "ok"));

        SingleFlight<String> hanging = new SingleFlight<>(r -> true, Duration.ofMillis(50), "gave up");
        CountDownLatch release = new CountDownLatch(1);
        CountDownLatch running = new CountDownLatch(1);
        var pool = Executors.newSingleThreadExecutor();
        try {
            Future<String> leader = pool.submit(() -> hanging.run("user", () -> {
                running.countDown();
                try {
                    release.await();
                } catch (InterruptedException e) {
                    throw new IllegalStateException(e);
                }
                return "done";
            }));
            running.await();
            assertEquals("gave up", hanging.run("user", () -> "never run"));
            release.countDown();
            assertEquals("done", leader.get(5, TimeUnit.SECONDS));
        } finally {
            pool.shutdownNow();
        }
    }
}
