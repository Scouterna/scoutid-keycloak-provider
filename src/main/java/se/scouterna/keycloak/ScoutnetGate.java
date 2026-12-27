package se.scouterna.keycloak;

import java.time.Duration;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Semaphore;
import java.util.function.LongSupplier;
import java.util.function.Predicate;
import java.util.function.Supplier;

/**
 * Keeps a slow or failing Scoutnet from tying up this node's request threads. A user for whom
 * Scoutnet was unavailable is not asked about again for {@link #BACKOFF}, and only a limited
 * number of fetches run at the same time. In both cases the answer is "unavailable", at once.
 */
final class ScoutnetGate {

    static final Duration BACKOFF = Duration.ofMinutes(2);
    static final int MAX_CONCURRENT = 8;
    /** Above this many remembered users, the expired ones are thrown out. */
    private static final int PRUNE_SIZE = 1000;

    private final Semaphore permits;
    private final LongSupplier nanos;
    private final Map<String, Long> unavailableSince = new ConcurrentHashMap<>();

    ScoutnetGate(int maxConcurrent, LongSupplier nanos) {
        this.permits = new Semaphore(maxConcurrent);
        this.nanos = nanos;
    }

    /** Runs {@code fetch}, or returns {@code rejected} without running it. */
    <T> T call(String userId, Supplier<T> fetch, Predicate<T> unavailable, T rejected) {
        Long since = unavailableSince.get(userId);
        if (since != null && !expired(since)) return rejected;
        if (!permits.tryAcquire()) return rejected;
        try {
            T result = fetch.get();
            if (unavailable.test(result)) remember(userId);
            else unavailableSince.remove(userId);
            return result;
        } finally {
            permits.release();
        }
    }

    /** The user's data was just fetched some other way (a password login): Scoutnet answers again. */
    void forget(String userId) {
        unavailableSince.remove(userId);
    }

    private void remember(String userId) {
        if (unavailableSince.size() >= PRUNE_SIZE) unavailableSince.values().removeIf(this::expired);
        unavailableSince.put(userId, nanos.getAsLong());
    }

    private boolean expired(long since) {
        return nanos.getAsLong() - since >= BACKOFF.toNanos();
    }
}
