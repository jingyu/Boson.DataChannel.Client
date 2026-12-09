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

import java.util.concurrent.CompletableFuture;
import java.util.function.BiConsumer;

import io.bosonnetwork.Id;

/**
 * Pluggable signaling transport SPI used by {@link DataChannelManager} and {@link DataChannel}
 * to exchange {@link SignalMessage}s between two Boson peers.
 *
 * <p>Implementations may carry signaling over Boson DHT subscriptions
 * ({@link DhtSignalingChannel}), Photon Messaging, WebSockets, LAN discovery, or any
 * application-defined E2EE channel.
 */
public interface SignalingChannel {
	/**
	 * Sends a signaling message to a remote peer.
	 *
	 * @param remotePeerId recipient peer's Boson {@link Id}
	 * @param message      the signaling message to transmit
	 * @return a future completing when the signaling transport accepts or delivers the message
	 */
	CompletableFuture<Void> send(Id remotePeerId, SignalMessage message);

	/**
	 * Registers a listener for incoming signaling messages from remote peers.
	 *
	 * @param listener callback invoked with {@code (remotePeerId, message)}
	 * @return a handle whose {@link AutoCloseable#close()} unregisters the listener
	 */
	AutoCloseable onMessage(BiConsumer<Id, SignalMessage> listener);
}
