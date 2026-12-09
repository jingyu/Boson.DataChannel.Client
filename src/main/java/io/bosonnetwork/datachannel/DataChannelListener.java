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

import org.jspecify.annotations.Nullable;

/**
 * Callback listener receiving lifecycle transitions, peer-initiated streams, and unreliable
 * datagrams for a {@link DataChannel}.
 *
 * <p>Callbacks are invoked on the channel's Vert.x event-loop context and must not block.
 */
public interface DataChannelListener {
	/**
	 * Invoked whenever the channel transitions to a new {@link ChannelState}.
	 *
	 * @param channel the channel
	 * @param state   the new state
	 */
	default void onStateChanged(DataChannel channel, ChannelState state) {
	}

	/**
	 * Invoked when the remote peer opens a new bidirectional or unidirectional QUIC stream.
	 *
	 * @param channel the channel
	 * @param stream  the newly opened stream
	 */
	default void onStream(DataChannel channel, DataStream stream) {
	}

	/**
	 * Invoked when an unreliable QUIC DATAGRAM frame arrives from the remote peer.
	 *
	 * @param channel  the channel
	 * @param datagram received datagram payload bytes
	 */
	default void onDatagram(DataChannel channel, byte[] datagram) {
	}

	/**
	 * Invoked once when the channel reaches a terminal state ({@link ChannelState#CLOSED} or
	 * {@link ChannelState#FAILED}) and all native resources and sockets have been released.
	 *
	 * @param channel the channel
	 * @param cause   failure cause, or {@code null} for a clean close
	 */
	default void onClosed(DataChannel channel, @Nullable Throwable cause) {
	}
}
