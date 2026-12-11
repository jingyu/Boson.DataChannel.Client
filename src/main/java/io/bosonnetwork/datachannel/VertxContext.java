/*
 * Copyright (c) 2026 -      bosonnetwork.io
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

package io.bosonnetwork.datachannel;

import java.util.Objects;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletionStage;

import io.vertx.core.Context;
import io.vertx.core.Future;
import io.vertx.core.Promise;
import io.vertx.core.Vertx;
import io.vertx.core.internal.ContextInternal;
import io.vertx.core.internal.VertxInternal;
import org.jspecify.annotations.Nullable;

import io.bosonnetwork.vertx.ContextualFuture;

/**
 * Package-private Vert.x context helper composed by data-channel components to keep internal
 * state mutations and promises bound to a single Vert.x event-loop context without leaking
 * Vert.x internals onto public class hierarchies.
 */
final class VertxContext {
	private final ContextInternal context;
	private final Vertx vertx;

	private VertxContext(Context context) {
		Objects.requireNonNull(context, "context");
		this.context = (ContextInternal) context;
		this.vertx = context.owner();
	}

	/**
	 * Creates a helper bound to an explicit Vert.x context.
	 */
	static VertxContext of(Context context) {
		return new VertxContext(context);
	}

	/**
	 * Creates a helper bound to a fresh dedicated {@code EventLoopContext} from {@code vertx}.
	 */
	static VertxContext ofNew(Vertx vertx) {
		Objects.requireNonNull(vertx, "vertx");
		return new VertxContext(((VertxInternal) vertx).createEventLoopContext());
	}

	/**
	 * Creates a helper bound to the calling thread's current {@code EventLoopContext} when it
	 * belongs to {@code vertx}, or a fresh {@code EventLoopContext} otherwise. Avoids
	 * {@link Vertx#getOrCreateContext()}'s non-Vert.x-thread sticky context aliasing.
	 */
	static VertxContext ofCurrentOrNew(Vertx vertx) {
		Objects.requireNonNull(vertx, "vertx");
		Context current = Vertx.currentContext();
		if (current != null && current.isEventLoopContext() && current.owner() == vertx) {
			return new VertxContext(current);
		}
		return ofNew(vertx);
	}

	Context context() {
		return context;
	}

	Vertx vertx() {
		return vertx;
	}

	<T extends @Nullable Object> Promise<T> promise() {
		return context.promise();
	}

	Future<Void> succeededFuture() {
		return context.succeededFuture();
	}

	<T extends @Nullable Object> Future<T> succeededFuture(T result) {
		return context.succeededFuture(result);
	}

	<T extends @Nullable Object> Future<T> failedFuture(Throwable cause) {
		return context.failedFuture(cause);
	}

	/**
	 * Converts an external {@link CompletionStage} into a Vert.x {@link Future} whose handlers
	 * always execute on this context.
	 */
	<T extends @Nullable Object> Future<T> toFuture(CompletionStage<? extends T> stage) {
		Future<T> source = ContextualFuture.toVertxFuture(stage);
		Promise<T> promise = promise();
		source.onComplete(ar -> {
			if (ar.succeeded()) {
				promise.tryComplete(ar.result());
			} else {
				promise.tryFail(ar.cause());
			}
		});
		return promise.future();
	}

	void runOnContext(Runnable action) {
		if (Vertx.currentContext() == context) {
			action.run();
		} else {
			context.runOnContext(v -> action.run());
		}
	}

	void deferOnContext(Runnable action) {
		context.runOnContext(v -> action.run());
	}

	<T extends @Nullable Object> Future<T> callOnContext(Callable<Future<T>> work) {
		if (Vertx.currentContext() == context) {
			try {
				return work.call();
			} catch (Throwable t) {
				return context.failedFuture(t);
			}
		}
		Promise<T> promise = promise();
		context.runOnContext(v -> {
			try {
				work.call().onComplete(ar -> {
					if (ar.succeeded()) {
						promise.tryComplete(ar.result());
					} else {
						promise.tryFail(ar.cause());
					}
				});
			} catch (Throwable t) {
				promise.tryFail(t);
			}
		});
		return promise.future();
	}

	<T extends @Nullable Object> Future<T> executeBlocking(Callable<T> blockingCodeHandler, boolean ordered) {
		return context.executeBlocking(blockingCodeHandler, ordered);
	}

	<T extends @Nullable Object> Future<T> executeBlocking(Callable<T> blockingCodeHandler) {
		return context.executeBlocking(blockingCodeHandler);
	}
}
