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
import java.util.concurrent.CompletableFuture;

import org.jspecify.annotations.Nullable;

/**
 * A single QUIC bidirectional or unidirectional stream multiplexed over a {@link DataChannel}.
 *
 * <p>Reads and writes return {@link CompletableFuture}s and participate in end-to-end QUIC flow
 * control:
 * <ul>
 *   <li>{@link #write(byte[], boolean)} completes only once QUIC has accepted all bytes into its
 *       send buffer, naturally pacing callers when the peer's receive window is full.</li>
 *   <li>{@link #read()} pulls chunks from the stream and returns {@code null} on clean peer FIN;
 *       stopping reads stops advancing QUIC {@code MAX_STREAM_DATA} once the local read buffer
 *       high watermark is reached.</li>
 * </ul>
 */
public final class DataStream {
	private static final byte[] EMPTY = new byte[0];

	private final DataChannel channel;
	private final long id;
	private final boolean bidirectional;
	private final boolean localInitiated;

	// All mutable stream state below is owned exclusively by channel.context.
	final Deque<PendingWrite> pendingWrites = new ArrayDeque<>();
	final Deque<byte[]> bufferedReads = new ArrayDeque<>();
	final Deque<CompletableFuture<byte @Nullable []>> pendingReaders = new ArrayDeque<>();
	int bufferedReadBytes;
	boolean nativeOpened;
	boolean localFinQueued;
	boolean localFinSent;
	boolean remoteFinReceived;
	@Nullable Throwable readError;
	@Nullable Throwable writeError;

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

	/**
	 * Writes bytes to this stream without sending FIN.
	 *
	 * @param data payload bytes to write
	 * @return a future completing once QUIC has accepted all bytes into its send buffer
	 */
	public CompletableFuture<Void> write(byte[] data) {
		return write(data, false);
	}

	/**
	 * Writes bytes to this stream, optionally ending the send direction with FIN.
	 *
	 * @param data payload bytes to write
	 * @param fin  {@code true} to send FIN after {@code data}
	 * @return a future completing once QUIC has accepted all bytes (and FIN if requested)
	 */
	public CompletableFuture<Void> write(byte[] data, boolean fin) {
		Objects.requireNonNull(data, "data");
		if (!isWritable()) {
			return CompletableFuture.failedFuture(new ChannelException(ChannelException.ErrorCode.QUIC_ERROR,
					"Stream " + id + " is receive-only"));
		}
		byte[] copy = data.length == 0 ? EMPTY : data.clone();
		CompletableFuture<Void> future = new CompletableFuture<>();
		channel.enqueueStreamWrite(this, copy, fin, future);
		return future;
	}

	/**
	 * Cleanly closes the write half of this stream by sending a QUIC FIN.
	 *
	 * @return a future completing once FIN has been accepted by QUIC
	 */
	public CompletableFuture<Void> finish() {
		return write(EMPTY, true);
	}

	/**
	 * Reads the next available chunk of bytes from this stream.
	 *
	 * @return a future completing with a non-empty byte array, or {@code null} when the peer has
	 *         cleanly finished sending (FIN) and all buffered bytes have been consumed
	 */
	public CompletableFuture<byte @Nullable []> read() {
		if (!isReadable()) {
			return CompletableFuture.failedFuture(new ChannelException(ChannelException.ErrorCode.QUIC_ERROR,
					"Stream " + id + " is send-only"));
		}
		CompletableFuture<byte @Nullable []> future = new CompletableFuture<>();
		channel.enqueueStreamRead(this, future);
		return future;
	}

	/**
	 * Abruptly resets this stream with the supplied QUIC application error code, sending
	 * {@code RESET_STREAM} (if writable) and/or {@code STOP_SENDING} (if readable).
	 *
	 * @param errorCode unsigned 62-bit QUIC application error code
	 * @return a future completing once the reset frames have been queued and flushed
	 */
	public CompletableFuture<Void> reset(long errorCode) {
		CompletableFuture<Void> future = new CompletableFuture<>();
		channel.resetStream(this, errorCode, future);
		return future;
	}

	// ---- Internal helpers called exclusively on channel.context ---------------------------------

	void deliverReadChunk(byte[] chunk) {
		if (chunk.length == 0) {
			return;
		}
		while (!pendingReaders.isEmpty()) {
			CompletableFuture<byte @Nullable []> reader = pendingReaders.poll();
			if (reader != null && reader.complete(chunk)) {
				return;
			}
		}
		bufferedReads.add(chunk);
		bufferedReadBytes += chunk.length;
	}

	boolean hasActivePendingReaders() {
		pendingReaders.removeIf(CompletableFuture::isDone);
		return !pendingReaders.isEmpty();
	}

	void markRemoteFin() {
		remoteFinReceived = true;
		if (bufferedReads.isEmpty()) {
			while (!pendingReaders.isEmpty()) {
				CompletableFuture<byte @Nullable []> reader = pendingReaders.poll();
				if (reader != null) {
					reader.complete(null);
				}
			}
		}
	}

	void failRead(Throwable error) {
		if (readError == null) {
			readError = error;
		}
		while (!pendingReaders.isEmpty()) {
			CompletableFuture<byte @Nullable []> reader = pendingReaders.poll();
			if (reader != null) {
				reader.completeExceptionally(readError);
			}
		}
	}

	void failWrite(Throwable error) {
		if (writeError == null) {
			writeError = error;
		}
		while (!pendingWrites.isEmpty()) {
			PendingWrite pw = pendingWrites.poll();
			if (pw != null) {
				pw.future.completeExceptionally(writeError);
			}
		}
	}

	void failAll(Throwable error) {
		failRead(error);
		failWrite(error);
	}

	boolean isFullyTerminated() {
		boolean writeDone = !isWritable()
				|| ((localFinSent || writeError != null) && pendingWrites.isEmpty());
		boolean readDone = !isReadable()
				|| ((remoteFinReceived || readError != null)
						&& bufferedReads.isEmpty() && !hasActivePendingReaders());
		return writeDone && readDone;
	}

	@Override
	public String toString() {
		return "DataStream[id=" + id + ", bidi=" + bidirectional + ", local=" + localInitiated + "]";
	}

	static final class PendingWrite {
		final byte[] data;
		int offset;
		final boolean fin;
		final CompletableFuture<Void> future;

		PendingWrite(byte[] data, boolean fin, CompletableFuture<Void> future) {
			this.data = data;
			this.fin = fin;
			this.future = future;
		}
	}
}
