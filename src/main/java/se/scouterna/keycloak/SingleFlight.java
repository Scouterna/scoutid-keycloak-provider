package se.scouterna.keycloak;

import java.time.Duration;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.Predicate;
import java.util.function.Supplier;

/**
 * Runs at most one task per key at a time. A caller that arrives while one is running waits for it,
 * and takes over its result if {@code shared} accepts it; otherwise it runs its own task next.
 * Nobody waits longer than {@code maxWait} for another caller's task; then {@code gaveUp} is the
 * result.
 */
final class SingleFlight<R> {

    private final ConcurrentHashMap<String, CompletableFuture<R>> running = new ConcurrentHashMap<>();
    private final Predicate<R> shared;

    private final Duration maxWait;
    private final R gaveUp;

    SingleFlight(Predicate<R> shared, Duration maxWait, R gaveUp) {
        this.shared = shared;
        this.maxWait = maxWait;
        this.gaveUp = gaveUp;
    }

    R run(String key, Supplier<R> task) {
        while (true) {
            CompletableFuture<R> mine = new CompletableFuture<>();
            CompletableFuture<R> other = running.putIfAbsent(key, mine);
            if (other == null) {
                try {
                    R result = task.get();
                    mine.complete(result);
                    return result;
                } finally {
                    running.remove(key, mine);
                    mine.complete(null); // no effect after success; frees the waiters after a failure
                }
            }
            R result;
            try {
                result = other.get(maxWait.toMillis(), TimeUnit.MILLISECONDS);
            } catch (TimeoutException e) {
                return gaveUp;
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return gaveUp;
            } catch (ExecutionException e) {
                throw new IllegalStateException(e); // only ever completed with a value
            }
            if (result != null && shared.test(result)) return result;
        }
    }
}
