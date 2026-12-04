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

import io.bosonnetwork.BosonException;

/**
 * Checked exception raised when a {@link PeerChannel}, {@link PeerStream}, signaling exchange,
 * certificate operation, or TURN credential fetch fails.
 */
public class ChannelException extends BosonException {
	private static final long serialVersionUID = 1L;

	/** Error categories for {@link ChannelException}. */
	public enum ErrorCode {
		/** Signaling transport or CBOR wire encoding/decoding error. */
		SIGNALING_ERROR,
		/** ICE connectivity checks failed to establish a usable candidate pair. */
		ICE_FAILED,
		/** QUIC transport or stream error. */
		QUIC_ERROR,
		/** Peer TLS certificate fingerprint or Boson Ed25519 identity binding verification failed. */
		AUTH_FAILED,
		/** Handshake, ICE gathering, or connect deadline expired. */
		TIMEOUT,
		/** The channel or stream has been closed. */
		CLOSED,
		/** A QUIC stream was reset or stopped by the peer. */
		STREAM_RESET,
		/** An outgoing QUIC datagram exceeds the current path/peer maximum datagram size. */
		DATAGRAM_TOO_LARGE,
		/** TURN REST credential fetch failed. */
		TURN_ERROR,
		/** Local UDP/TCP socket I/O error. */
		IO_ERROR,
		/** Simultaneous offer glare caused the local offer to yield to the peer's offer. */
		GLARE_YIELDED
	}

	/** @serial Error category. */
	private final ErrorCode code;

	/** @serial Optional QUIC application or stream error code. */
	private final long applicationErrorCode;

	/**
	 * Creates a channel exception with an error code and message.
	 *
	 * @param code    error category
	 * @param message detail message
	 */
	public ChannelException(ErrorCode code, String message) {
		this(code, 0L, message, null);
	}

	/**
	 * Creates a channel exception with an error code, message, and cause.
	 *
	 * @param code    error category
	 * @param message detail message
	 * @param cause   underlying cause, or {@code null}
	 */
	public ChannelException(ErrorCode code, String message, @Nullable Throwable cause) {
		this(code, 0L, message, cause);
	}

	/**
	 * Creates a channel exception with an error code, QUIC application/stream error code, message, and cause.
	 *
	 * @param code                 error category
	 * @param applicationErrorCode optional QUIC application or stream error code
	 * @param message              detail message
	 * @param cause                underlying cause, or {@code null}
	 */
	public ChannelException(ErrorCode code, long applicationErrorCode, String message, @Nullable Throwable cause) {
		super(message, cause);
		this.code = code;
		this.applicationErrorCode = applicationErrorCode;
	}

	/**
	 * Returns the error category.
	 *
	 * @return the error code
	 */
	public ErrorCode getCode() {
		return code;
	}

	/**
	 * Returns the associated QUIC application or stream error code, or {@code 0} if not applicable.
	 *
	 * @return the application or stream error code
	 */
	public long getApplicationErrorCode() {
		return applicationErrorCode;
	}
}
