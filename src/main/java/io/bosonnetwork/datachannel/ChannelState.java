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

/**
 * Lifecycle state of a {@link DataChannel}.
 */
public enum ChannelState {
	/** Channel created, awaiting ICE server fetch and initial local setup. */
	NEW,
	/** Gathering ICE candidates and exchanging Offer/Answer over signaling. */
	SIGNALING,
	/** Performing ICE connectivity checks to nominate a direct or relayed pair. */
	ICE_CONNECTING,
	/** ICE pair nominated; executing the QUIC TLS 1.3 mutual-authentication handshake. */
	QUIC_HANDSHAKING,
	/** QUIC handshake and peer authentication succeeded; streams and datagrams are open. */
	CONNECTED,
	/** Graceful QUIC close and TURN deallocation in progress. */
	CLOSING,
	/** Channel has terminated and released all sockets and native handles. */
	CLOSED,
	/** Channel failed before or during connection. */
	FAILED
}
