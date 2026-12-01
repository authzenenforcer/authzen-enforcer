package io.github.authzenenforcer.core.internal.concurrent;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import org.junit.jupiter.api.Test;

class TimeoutsTest {

    private static final String DELAY_THREAD = "CompletableFutureDelayScheduler";

    @Test
    void completesWithTheValueOfTheSource() {
        CompletableFuture<String> source = new CompletableFuture<>();
        CompletableFuture<String> bounded = Timeouts.within(source, 5, TimeUnit.SECONDS);

        source.complete("value");

        assertEquals("value", bounded.join());
    }

    @Test
    void completesWithTheFailureOfTheSource() {
        CompletableFuture<String> source = new CompletableFuture<>();
        CompletableFuture<String> bounded = Timeouts.within(source, 5, TimeUnit.SECONDS);
        IllegalStateException failure = new IllegalStateException("failed");

        source.completeExceptionally(failure);

        ExecutionException thrown = assertThrows(ExecutionException.class, () -> bounded.get(5, TimeUnit.SECONDS));
        assertSame(failure, thrown.getCause());
    }

    @Test
    void cancelsTheSourceWhenTheTimeoutPasses() {
        CompletableFuture<String> source = new CompletableFuture<>();
        CompletableFuture<String> bounded = Timeouts.within(source, 10, TimeUnit.MILLISECONDS);

        CompletionException thrown = assertThrows(CompletionException.class, bounded::join);

        assertInstanceOf(TimeoutException.class, thrown.getCause());
        assertTrue(source.isCancelled(), "the source is cancelled before the result completes");
    }

    @Test
    void completesWhenCancellingTheSourceFails() {
        CompletableFuture<String> source = new CompletableFuture<>() {
            @Override
            public boolean cancel(boolean mayInterruptIfRunning) {
                throw new IllegalStateException("refused");
            }
        };
        CompletableFuture<String> bounded = Timeouts.within(source, 10, TimeUnit.MILLISECONDS);

        CompletionException thrown = assertThrows(CompletionException.class,
                () -> bounded.orTimeout(5, TimeUnit.SECONDS).join());

        assertInstanceOf(TimeoutException.class, thrown.getCause());
    }

    // Repeated, since the earlier hand-over raced: the pool finished first in about one run of 500
    @Test
    void neverRunsADependentStageOnTheDelayThread() {
        for (int i = 0; i < 1000; i++) {
            CompletableFuture<String> thread = new CompletableFuture<>();
            Timeouts.within(new CompletableFuture<>(), 100, TimeUnit.MICROSECONDS)
                    .handle((value, error) -> CompletableFuture.completedFuture(error))
                    .thenCompose(stage -> stage)
                    .whenComplete((value, error) -> thread.complete(Thread.currentThread().getName()));

            String name = thread.orTimeout(5, TimeUnit.SECONDS).join();
            assertFalse(name.contains(DELAY_THREAD), name);
        }
    }

    @Test
    void refusesAFutureWithoutACopy() {
        CompletableFuture<String> faulty = new CompletableFuture<>() {
            @Override
            public CompletableFuture<String> copy() {
                return null;
            }
        };

        assertThrows(NullPointerException.class, () -> Timeouts.within(faulty, 1, TimeUnit.SECONDS));
    }
}
