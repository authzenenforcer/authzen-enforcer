package io.github.authzenenforcer.core.internal.concurrent;

import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * Timeouts whose continuations never run on the JDK's delay thread.
 *
 * <p>{@link CompletableFuture#orTimeout(long, TimeUnit)} completes its future on the single delay
 * thread that every timeout in the JVM shares, and the stages that depend on that future run there
 * too. Handing the work to a pool from such a stage is not enough: if the pool finishes it before
 * the delay thread attaches the next stage, the delay thread runs that stage itself.
 */
public final class Timeouts {

    private Timeouts() {
    }

    /**
     * Returns a future that completes like {@code source}, or that, if {@code source} is not complete
     * within the timeout, cancels {@code source} and completes exceptionally with a
     * {@link TimeoutException}.
     *
     * <p>A timeout is handled on a thread of the default asynchronous pool: the delay thread only
     * hands it over. Stages attached to the returned future before the timeout passes therefore
     * never run on the delay thread. Otherwise the returned future completes on the thread that
     * completes {@code source}, with the failure wrapped as by {@link CompletableFuture#copy()}.
     *
     * @param source  the future to bound; it is cancelled when the timeout passes
     * @param timeout how long to wait, in units of {@code unit}
     * @param unit    the unit of {@code timeout}
     * @param <T>     the result type
     * @return a new future
     * @throws NullPointerException if {@code source} gives no copy
     */
    public static <T> CompletableFuture<T> within(CompletableFuture<T> source, long timeout, TimeUnit unit) {
        CompletableFuture<T> copy = Objects.requireNonNull(source.copy(), "the future gave no copy");
        CompletableFuture<T> result = new CompletableFuture<>();
        copy.orTimeout(timeout, unit).whenComplete((value, error) -> {
            if (error instanceof TimeoutException) {
                CompletableFuture.runAsync(() -> {
                    // A faulty future that throws on cancel must not leave the result pending
                    try {
                        source.cancel(true);
                    } finally {
                        result.completeExceptionally(error);
                    }
                });
            } else if (error != null) {
                result.completeExceptionally(error);
            } else {
                result.complete(value);
            }
        });
        return result;
    }
}
