/*
 * Copyright (c) 2026 bosonnetwork.io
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

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

import io.vertx.core.Future;
import io.vertx.core.Handler;
import io.vertx.core.Promise;
import io.vertx.core.buffer.Buffer;
import io.vertx.core.streams.ReadStream;
import io.vertx.core.streams.WriteStream;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import io.bosonnetwork.vertx.ContextualFuture;

/**
 * A single QUIC bidirectional or unidirectional stream multiplexed over a {@link DataChannel},
 * implementing Vert.x {@link ReadStream}{@code <Buffer>} and {@link WriteStream}{@code <Buffer>}
 * so streams can be piped directly to and from Vert.x sockets, files, and HTTP bodies via
 * {@link #pipeTo(WriteStream)}.
 *
 * <p>Both directions participate directly in end-to-end QUIC flow control and are safe to drive
 * from any Vert.x context (for example, a {@link io.vertx.core.net.NetSocket} running on a
 * different event loop):
 * <ul>
 *   <li>{@link #write(Buffer)} and {@link #end(Buffer)} track queued bytes synchronously so
 *       {@link #writeQueueFull()} reflects backpressure immediately on the caller's event loop,
 *       and {@link #drainHandler(Handler)} fires when QUIC drains the queue to at most half of
 *       {@link #setWriteQueueMaxSize(int)}.</li>
 *   <li>{@link #pause()}, {@link #resume()}, and {@link #fetch(long)} control read delivery;
 *       while paused or before {@link #handler(Handler)} is installed, incoming data buffers up to
 *       {@link DataChannelConfig#getStreamReadBufferBytes()} and then halts QUIC
 *       {@code MAX_STREAM_DATA} window advancement until reading resumes.</li>
 *   <li>{@link #end()} / {@link #end(Buffer)} sends QUIC FIN (half-close); peer FIN invokes
 *       {@link #endHandler(Handler)} once all buffered chunks have been delivered.</li>
 * </ul>
 *
 * <p>For unidirectional streams, check {@link #isReadable()} and {@link #isWritable()}. Invoking
 * write operations on a receive-only stream fails the returned {@link Future}; installing read
 * handlers or demand controls on a send-only stream throws {@link IllegalStateException}.
 */
public final class DataStream implements ReadStream<Buffer>, WriteStream<Buffer> {
	private static final Logger log = LoggerFactory.getLogger(DataStream.class);
	private static final byte[] EMPTY = new byte[0];
	static final int DEFAULT_WRITE_QUEUE_MAX_SIZE = 256 * 1024;

	private final DataChannel channel;
	private final long id;
	private final boolean bidirectional;
	private final boolean localInitiated;

	// Cross-context write backpressure accounting (updated atomically on caller thread in write/end
	// and decremented on channel.context as QUIC accepts or fails queued bytes).
	final AtomicLong queuedWriteBytes = new AtomicLong();
	private final AtomicBoolean writeQueueWasFull = new AtomicBoolean();
	private final AtomicBoolean writeQueueFullObserved = new AtomicBoolean();
	volatile int writeQueueMaxSize = DEFAULT_WRITE_QUEUE_MAX_SIZE;

	// All mutable stream state below is owned exclusively by channel.context.
	final Deque<PendingWrite> pendingWrites = new ArrayDeque<>();
	final Deque<Buffer> bufferedReads = new ArrayDeque<>();
	int bufferedReadBytes;
	boolean nativeOpened;
	boolean localFinQueued;
	boolean localFinSent;
	boolean flushingWrites;
	@Nullable Future<Void> endFuture;
	boolean remoteFinReceived;
	boolean readEnded;
	@Nullable Throwable readError;
	@Nullable Throwable writeError;

	private @Nullable Handler<Buffer> dataHandler;
	private @Nullable Handler<Void> endHandler;
	private @Nullable Handler<Void> drainHandler;
	private @Nullable Handler<Throwable> exceptionHandler;
	private long demand = Long.MAX_VALUE;
	private boolean pumpingRead;
	private boolean endNotified;
	private boolean readErrorNotified;
	private boolean writeErrorNotified;

	DataStream(DataChannel channel, long id, boolean bidirectional, boolean localInitiated) {
		this.channel = channel;
		this.id = id;
		this.bidirectional = bidirectional;
		this.localInitiated = localInitiated;
		this.nativeOpened = !localInitiated;
	}

	/** @return the QUIC stream identifier */
	public long getId() {
		return id;
	}

	/** @return {@code true} for bidirectional streams, {@code false} for unidirectional streams */
	public boolean isBidirectional() {
		return bidirectional;
	}

	/** @return {@code true} if initiated locally, {@code false} if initiated by the remote peer */
	public boolean isLocalInitiated() {
		return localInitiated;
	}

	/** @return {@code true} if the local side can write to this stream */
	public boolean isWritable() {
		return bidirectional || localInitiated;
	}

	/** @return {@code true} if the local side can read from this stream */
	public boolean isReadable() {
		return bidirectional || !localInitiated;
	}

	/** @return the owning {@link DataChannel} */
	public DataChannel getChannel() {
		return channel;
	}

	// ---- StreamBase / ReadStream<Buffer> / WriteStream<Buffer> ----------------------------------

	@Override
	public DataStream exceptionHandler(@Nullable Handler<Throwable> handler) {
		channel.runOnContext(() -> {
			this.exceptionHandler = handler;
			if (handler != null) {
				channel.deferOnContext(this::maybeNotifyPendingErrors);
			}
		});
		return this;
	}

	@Override
	public DataStream handler(@Nullable Handler<Buffer> handler) {
		if (!isReadable() && handler != null) {
			throw new IllegalStateException("Stream " + id + " is send-only");
		}
		channel.runOnContext(() -> {
			this.dataHandler = handler;
			if (handler != null) {
				channel.deferOnContext(this::pumpRead);
			}
		});
		return this;
	}

	@Override
	public DataStream pause() {
		if (!isReadable()) {
			throw new IllegalStateException("Stream " + id + " is send-only");
		}
		channel.runOnContext(() -> demand = 0L);
		return this;
	}

	@Override
	public DataStream resume() {
		return fetch(Long.MAX_VALUE);
	}

	@Override
	public DataStream fetch(long amount) {
		if (!isReadable()) {
			throw new IllegalStateException("Stream " + id + " is send-only");
		}
		if (amount < 0L) {
			throw new IllegalArgumentException("amount must be >= 0");
		}
		if (amount == 0L) {
			return this;
		}
		channel.runOnContext(() -> {
			long next = demand + amount;
			demand = next < 0L ? Long.MAX_VALUE : next;
			channel.deferOnContext(this::pumpRead);
		});
		return this;
	}

	@Override
	public DataStream endHandler(@Nullable Handler<Void> handler) {
		if (!isReadable() && handler != null) {
			throw new IllegalStateException("Stream " + id + " is send-only");
		}
		channel.runOnContext(() -> {
			this.endHandler = handler;
			if (handler != null && readEnded && !endNotified) {
				channel.deferOnContext(this::maybeNotifyEnd);
			}
		});
		return this;
	}

	@Override
	public Future<Void> write(Buffer data) {
		Objects.requireNonNull(data, "data");
		return writeInternal(data, false);
	}

	@Override
	public Future<Void> end() {
		return writeInternal(null, true);
	}

	@Override
	public Future<Void> end(Buffer data) {
		Objects.requireNonNull(data, "data");
		return writeInternal(data, true);
	}

	private Future<Void> writeInternal(@Nullable Buffer data, boolean fin) {
		if (!isWritable()) {
			return ContextualFuture.onCaller(channel.failedContextFuture(
					new ChannelException(ChannelException.ErrorCode.QUIC_ERROR,
							"Stream " + id + " is receive-only")));
		}
		byte[] copy = (data == null || data.length() == 0) ? EMPTY : data.getBytes();
		if (copy.length > 0) {
			long queued = queuedWriteBytes.addAndGet(copy.length);
			if (queued >= writeQueueMaxSize) {
				writeQueueWasFull.set(true);
			}
		}
		Future<Void> future = channel.enqueueStreamWrite(this, copy, fin);
		return ContextualFuture.onCaller(future);
	}

	@Override
	public DataStream setWriteQueueMaxSize(int maxSize) {
		if (!isWritable()) {
			throw new IllegalStateException("Stream " + id + " is receive-only");
		}
		if (maxSize < 1) {
			throw new IllegalArgumentException("maxSize must be >= 1");
		}
		this.writeQueueMaxSize = maxSize;
		channel.deferOnContext(this::maybeNotifyDrain);
		return this;
	}

	@Override
	public boolean writeQueueFull() {
		if (!isWritable()) {
			return false;
		}
		int max = writeQueueMaxSize;
		long queued = queuedWriteBytes.get();
		if (queued >= max) {
			writeQueueFullObserved.set(true);
			writeQueueWasFull.set(true);
			// Re-check in case channel.context drained the queue concurrently before writeQueueWasFull was set.
			if (queuedWriteBytes.get() <= max / 2) {
				channel.deferOnContext(this::maybeNotifyDrain);
			}
			return true;
		}
		return false;
	}

	@Override
	public DataStream drainHandler(@Nullable Handler<Void> handler) {
		if (!isWritable() && handler != null) {
			throw new IllegalStateException("Stream " + id + " is receive-only");
		}
		boolean observedFull = writeQueueFullObserved.getAndSet(false) && handler != null;
		channel.runOnContext(() -> {
			this.drainHandler = handler;
			if (handler != null) {
				// Pipe pauses its source before registering. A previous handler may have
				// already consumed the drain notification before that pause took effect.
				if (observedFull) {
					writeQueueWasFull.set(true);
				}
				channel.deferOnContext(this::maybeNotifyDrain);
			}
		});
		return this;
	}

	/**
	 * Abruptly resets this stream with the supplied QUIC application error code, sending
	 * {@code RESET_STREAM} (if writable) and/or {@code STOP_SENDING} (if readable).
	 *
	 * @param errorCode unsigned 62-bit QUIC application error code
	 * @return a future completing once the reset frames have been queued and flushed
	 */
	public Future<Void> reset(long errorCode) {
		return ContextualFuture.onCaller(channel.resetStream(this, errorCode));
	}

	// ---- Internal helpers called exclusively on channel.context ---------------------------------

	boolean canAcceptMoreReadBytes(int maxBufferBytes) {
		if (demand <= 0L) {
			return false;
		}
		if (dataHandler != null && bufferedReads.isEmpty()) {
			return true;
		}
		return bufferedReadBytes < maxBufferBytes;
	}

	void onReadChunk(Buffer chunk) {
		if (chunk.length() == 0) {
			return;
		}
		if (dataHandler != null && demand > 0L && bufferedReads.isEmpty() && !pumpingRead) {
			if (demand != Long.MAX_VALUE) {
				demand--;
			}
			pumpingRead = true;
			try {
				deliverChunk(chunk);
			} finally {
				pumpingRead = false;
			}
			return;
		}
		bufferedReads.addLast(chunk);
		bufferedReadBytes += chunk.length();
	}

	void pumpRead() {
		if (pumpingRead) {
			return;
		}
		pumpingRead = true;
		try {
			while (dataHandler != null && demand > 0L && !bufferedReads.isEmpty() && readError == null) {
				Buffer chunk = bufferedReads.pollFirst();
				if (chunk == null) {
					break;
				}
				bufferedReadBytes -= chunk.length();
				if (demand != Long.MAX_VALUE) {
					demand--;
				}
				deliverChunk(chunk);
			}
		} finally {
			pumpingRead = false;
		}

		if (readError != null) {
			maybeNotifyPendingErrors();
		} else if (remoteFinReceived && bufferedReads.isEmpty()) {
			maybeFinishRead();
		} else if (dataHandler != null && demand > 0L) {
			channel.resumeStreamRead(this);
		}
		channel.maybeEvictStream(this);
	}

	void markRemoteFin() {
		remoteFinReceived = true;
		if (bufferedReads.isEmpty()) {
			maybeFinishRead();
		}
	}

	private void maybeFinishRead() {
		if (readEnded || readError != null || !remoteFinReceived || !bufferedReads.isEmpty()) {
			return;
		}
		if (demand <= 0L) {
			return;
		}
		readEnded = true;
		if (endHandler != null && !endNotified) {
			notifyEnd();
		}
	}

	void recordWriteBytesAccepted(int bytes) {
		if (bytes > 0) {
			queuedWriteBytes.addAndGet(-bytes);
		}
	}

	void onWriteRejectedBeforeQueue(int bytes) {
		if (bytes > 0) {
			queuedWriteBytes.addAndGet(-bytes);
		}
	}

	void maybeNotifyDrain() {
		if (localFinQueued || writeError != null || !writeQueueWasFull.get()) {
			return;
		}
		if (queuedWriteBytes.get() > writeQueueMaxSize / 2) {
			return;
		}
		Handler<Void> h = drainHandler;
		if (h == null) {
			return;
		}
		if (!writeQueueWasFull.compareAndSet(true, false)) {
			return;
		}
		try {
			h.handle(null);
		} catch (Throwable t) {
			log.warn("Unhandled exception in DataStream drainHandler for stream {}", id, t);
		}
	}

	void failRead(Throwable error) {
		if (readError == null) {
			readError = error;
		}
		bufferedReads.clear();
		bufferedReadBytes = 0;
		maybeNotifyPendingErrors();
	}

	void failWrite(Throwable error) {
		if (writeError == null) {
			writeError = error;
		}
		long removedBytes = 0L;
		while (!pendingWrites.isEmpty()) {
			PendingWrite pw = pendingWrites.poll();
			if (pw != null) {
				removedBytes += (pw.data.length - pw.offset);
				pw.promise.tryFail(writeError);
			}
		}
		if (removedBytes > 0L) {
			queuedWriteBytes.addAndGet(-removedBytes);
		}
		maybeNotifyPendingErrors();
	}

	void failAll(Throwable error) {
		boolean notifyRead = isReadable() && readError == null;
		boolean notifyWrite = isWritable() && writeError == null;
		if (readError == null) {
			readError = error;
		}
		if (writeError == null) {
			writeError = error;
		}
		bufferedReads.clear();
		bufferedReadBytes = 0;
		long removedBytes = 0L;
		while (!pendingWrites.isEmpty()) {
			PendingWrite pw = pendingWrites.poll();
			if (pw != null) {
				removedBytes += (pw.data.length - pw.offset);
				pw.promise.tryFail(writeError);
			}
		}
		if (removedBytes > 0L) {
			queuedWriteBytes.addAndGet(-removedBytes);
		}
		if (notifyRead || notifyWrite) {
			// Deliver the shared terminal error at most once to exceptionHandler.
			if (exceptionHandler != null && !readErrorNotified && !writeErrorNotified) {
				readErrorNotified = true;
				writeErrorNotified = true;
				notifyException(error);
			}
		}
	}

	boolean isFullyTerminated() {
		boolean writeDone = !isWritable()
				|| ((localFinSent || writeError != null) && pendingWrites.isEmpty());
		boolean readDone = !isReadable()
				|| (readError != null || (readEnded && bufferedReads.isEmpty()));
		return writeDone && readDone;
	}

	private void deliverChunk(Buffer chunk) {
		Handler<Buffer> h = dataHandler;
		if (h == null) {
			bufferedReads.addFirst(chunk);
			bufferedReadBytes += chunk.length();
			return;
		}
		try {
			h.handle(chunk);
		} catch (Throwable t) {
			// Pause delivery on handler exception so a faulty handler cannot spin the event loop.
			demand = 0L;
			notifyException(t);
		}
	}

	private void maybeNotifyEnd() {
		if (readEnded && !endNotified && endHandler != null) {
			notifyEnd();
		}
	}

	private void notifyEnd() {
		endNotified = true;
		Handler<Void> h = endHandler;
		if (h != null) {
			try {
				h.handle(null);
			} catch (Throwable t) {
				log.warn("Unhandled exception in DataStream endHandler for stream {}", id, t);
			}
		}
	}

	private void maybeNotifyPendingErrors() {
		Handler<Throwable> h = exceptionHandler;
		if (h == null) {
			return;
		}
		if (readError != null && !readErrorNotified) {
			readErrorNotified = true;
			if (writeError == readError) {
				writeErrorNotified = true;
			}
			notifyException(readError);
		}
		if (writeError != null && !writeErrorNotified) {
			writeErrorNotified = true;
			notifyException(writeError);
		}
	}

	private void notifyException(Throwable error) {
		Handler<Throwable> h = exceptionHandler;
		if (h != null) {
			try {
				h.handle(error);
			} catch (Throwable ignored) {
				// Swallow: an exception from exceptionHandler must not propagate onto the event loop.
			}
		}
	}

	@Override
	public String toString() {
		return "DataStream[id=" + id + ", bidi=" + bidirectional + ", local=" + localInitiated + "]";
	}

	static final class PendingWrite {
		final byte[] data;
		int offset;
		final boolean fin;
		final Promise<Void> promise;

		PendingWrite(byte[] data, boolean fin, Promise<Void> promise) {
			this.data = data;
			this.fin = fin;
			this.promise = promise;
		}
	}
}
