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

import java.net.InetAddress;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * Immutable configuration for {@link DataChannel} and {@link DataChannelManager}.
 */
public final class DataChannelConfig {
	/** Default QUIC ALPN protocol string. */
	public static final String DEFAULT_ALPN = SignalMessage.DEFAULT_ALPN;

	/** Default overall ICE + QUIC connect timeout. */
	public static final Duration DEFAULT_CONNECT_TIMEOUT = Duration.ofSeconds(30);

	/** Default QUIC idle timeout. */
	public static final Duration DEFAULT_IDLE_TIMEOUT = Duration.ofSeconds(30);

	/** Default QUIC ACK-eliciting keepalive interval to keep NAT pinholes and TURN bindings fresh. */
	public static final Duration DEFAULT_KEEPALIVE_INTERVAL = Duration.ofSeconds(15);

	/** Default maximum age for incoming signaling offers before they are rejected as stale. */
	public static final Duration DEFAULT_MAX_OFFER_AGE = Duration.ofMinutes(5);

	/** Default maximum concurrent peer-initiated bidirectional streams. */
	public static final long DEFAULT_MAX_BIDI_STREAMS = 128L;

	/** Default maximum concurrent peer-initiated unidirectional streams. */
	public static final long DEFAULT_MAX_UNI_STREAMS = 128L;

	/** Default connection-level receive flow-control window (4 MiB). */
	public static final long DEFAULT_INITIAL_MAX_DATA = 4L * 1024L * 1024L;

	/** Default per-stream receive flow-control window (1 MiB). */
	public static final long DEFAULT_INITIAL_MAX_STREAM_DATA = 1024L * 1024L;

	/** Default QUIC DATAGRAM send and receive queue capacities. */
	public static final int DEFAULT_DATAGRAM_QUEUE_CAPACITY = 128;

	/** Default maximum buffered unread bytes per stream in Java heap before applying QUIC backpressure. */
	public static final int DEFAULT_STREAM_READ_BUFFER_BYTES = 256 * 1024;

	private final String alpn;
	private final Duration connectTimeout;
	private final Duration idleTimeout;
	private final Duration keepaliveInterval;
	private final Duration maxOfferAge;
	private final long maxBidiStreams;
	private final long maxUniStreams;
	private final long initialMaxData;
	private final long initialMaxStreamData;
	private final int datagramQueueCapacity;
	private final int streamReadBufferBytes;
	private final boolean requireIdentityBinding;
	private final boolean trickleIce;
	private final boolean enableHostCandidates;
	private final List<InetAddress> bindAddresses;

	private DataChannelConfig(Builder builder) {
		this.alpn = builder.alpn;
		this.connectTimeout = builder.connectTimeout;
		this.idleTimeout = builder.idleTimeout;
		this.keepaliveInterval = builder.keepaliveInterval;
		this.maxOfferAge = builder.maxOfferAge;
		this.maxBidiStreams = builder.maxBidiStreams;
		this.maxUniStreams = builder.maxUniStreams;
		this.initialMaxData = builder.initialMaxData;
		this.initialMaxStreamData = builder.initialMaxStreamData;
		this.datagramQueueCapacity = builder.datagramQueueCapacity;
		this.streamReadBufferBytes = builder.streamReadBufferBytes;
		this.requireIdentityBinding = builder.requireIdentityBinding;
		this.trickleIce = builder.trickleIce;
		this.enableHostCandidates = builder.enableHostCandidates;
		this.bindAddresses = List.copyOf(builder.bindAddresses);
	}

	/**
	 * Creates a new {@link Builder} with default settings.
	 *
	 * @return a new builder
	 */
	public static Builder builder() {
		return new Builder();
	}

	/**
	 * Returns a configuration instance with all default settings.
	 *
	 * @return default configuration
	 */
	public static DataChannelConfig defaults() {
		return builder().build();
	}

	/** @return QUIC ALPN protocol identifier */
	public String getAlpn() {
		return alpn;
	}

	/** @return overall connect timeout covering signaling, ICE, and QUIC handshake */
	public Duration getConnectTimeout() {
		return connectTimeout;
	}

	/** @return QUIC max idle timeout */
	public Duration getIdleTimeout() {
		return idleTimeout;
	}

	/** @return periodic QUIC keepalive interval ({@link Duration#ZERO} disables keepalive) */
	public Duration getKeepaliveInterval() {
		return keepaliveInterval;
	}

	/** @return initial maximum concurrent peer-initiated bidirectional streams */
	public long getMaxBidiStreams() {
		return maxBidiStreams;
	}

	/** @return initial maximum concurrent peer-initiated unidirectional streams */
	public long getMaxUniStreams() {
		return maxUniStreams;
	}

	/** @return initial connection-level receive flow-control window in bytes */
	public long getInitialMaxData() {
		return initialMaxData;
	}

	/** @return initial per-stream receive flow-control window in bytes */
	public long getInitialMaxStreamData() {
		return initialMaxStreamData;
	}

	/** @return QUIC DATAGRAM send/receive queue capacity in frames */
	public int getDatagramQueueCapacity() {
		return datagramQueueCapacity;
	}

	/** @return per-stream Java read buffer high watermark in bytes */
	public int getStreamReadBufferBytes() {
		return streamReadBufferBytes;
	}

	/** @return {@code true} to require a verified Boson Ed25519 identity binding in the peer's TLS cert */
	public boolean isRequireIdentityBinding() {
		return requireIdentityBinding;
	}

	/** @return {@code true} to enable RFC 8838 trickle ICE */
	public boolean isTrickleIce() {
		return trickleIce;
	}

	/** @return {@code true} to bind local host UDP sockets for direct/srflx ICE candidates */
	public boolean isEnableHostCandidates() {
		return enableHostCandidates;
	}

	/** @return explicit local interface addresses to bind, or empty list for automatic discovery */
	public List<InetAddress> getBindAddresses() {
		return bindAddresses;
	}

	/** @return maximum allowed age for incoming signaling offers ({@link Duration#ZERO} disables age checks) */
	public Duration getMaxOfferAge() {
		return maxOfferAge;
	}

	/** Builder for immutable {@link DataChannelConfig} instances. */
	public static final class Builder {
		private String alpn = DEFAULT_ALPN;
		private Duration connectTimeout = DEFAULT_CONNECT_TIMEOUT;
		private Duration idleTimeout = DEFAULT_IDLE_TIMEOUT;
		private Duration keepaliveInterval = DEFAULT_KEEPALIVE_INTERVAL;
		private Duration maxOfferAge = DEFAULT_MAX_OFFER_AGE;
		private long maxBidiStreams = DEFAULT_MAX_BIDI_STREAMS;
		private long maxUniStreams = DEFAULT_MAX_UNI_STREAMS;
		private long initialMaxData = DEFAULT_INITIAL_MAX_DATA;
		private long initialMaxStreamData = DEFAULT_INITIAL_MAX_STREAM_DATA;
		private int datagramQueueCapacity = DEFAULT_DATAGRAM_QUEUE_CAPACITY;
		private int streamReadBufferBytes = DEFAULT_STREAM_READ_BUFFER_BYTES;
		private boolean requireIdentityBinding = false;
		private boolean trickleIce = true;
		private boolean enableHostCandidates = true;
		private final List<InetAddress> bindAddresses = new ArrayList<>();

		private Builder() {
		}

		/**
		 * Sets the QUIC ALPN protocol identifier.
		 *
		 * @param alpn non-empty ALPN string
		 * @return this builder
		 */
		public Builder alpn(String alpn) {
			if (Objects.requireNonNull(alpn, "alpn").isEmpty()) {
				throw new IllegalArgumentException("alpn must be non-empty");
			}
			this.alpn = alpn;
			return this;
		}

		/**
		 * Sets the overall connect timeout.
		 *
		 * @param connectTimeout positive duration
		 * @return this builder
		 */
		public Builder connectTimeout(Duration connectTimeout) {
			Objects.requireNonNull(connectTimeout, "connectTimeout");
			if (connectTimeout.isNegative() || connectTimeout.isZero()) {
				throw new IllegalArgumentException("connectTimeout must be positive");
			}
			this.connectTimeout = connectTimeout;
			return this;
		}

		/**
		 * Sets the QUIC {@code max_idle_timeout} duration.
		 *
		 * @param idleTimeout non-negative duration ({@link Duration#ZERO} for no idle timeout)
		 * @return this builder
		 */
		public Builder idleTimeout(Duration idleTimeout) {
			Objects.requireNonNull(idleTimeout, "idleTimeout");
			if (idleTimeout.isNegative()) {
				throw new IllegalArgumentException("idleTimeout must be non-negative");
			}
			this.idleTimeout = idleTimeout;
			return this;
		}

		/**
		 * Sets the periodic QUIC keepalive interval ({@link Duration#ZERO} disables keepalive).
		 *
		 * @param keepaliveInterval non-negative duration
		 * @return this builder
		 */
		public Builder keepaliveInterval(Duration keepaliveInterval) {
			Objects.requireNonNull(keepaliveInterval, "keepaliveInterval");
			if (keepaliveInterval.isNegative()) {
				throw new IllegalArgumentException("keepaliveInterval must be non-negative");
			}
			this.keepaliveInterval = keepaliveInterval;
			return this;
		}

		/**
		 * Sets the maximum allowed age for incoming signaling offers that carry a creation timestamp
		 * ({@link Duration#ZERO} disables age filtering).
		 *
		 * @param maxOfferAge non-negative duration
		 * @return this builder
		 */
		public Builder maxOfferAge(Duration maxOfferAge) {
			Objects.requireNonNull(maxOfferAge, "maxOfferAge");
			if (maxOfferAge.isNegative()) {
				throw new IllegalArgumentException("maxOfferAge must be non-negative");
			}
			this.maxOfferAge = maxOfferAge;
			return this;
		}

		/**
		 * Sets the maximum concurrent peer-initiated bidirectional streams.
		 *
		 * @param maxBidiStreams non-negative stream count
		 * @return this builder
		 */
		public Builder maxBidiStreams(long maxBidiStreams) {
			if (maxBidiStreams < 0) {
				throw new IllegalArgumentException("maxBidiStreams must be non-negative");
			}
			this.maxBidiStreams = maxBidiStreams;
			return this;
		}

		/**
		 * Sets the maximum concurrent peer-initiated unidirectional streams.
		 *
		 * @param maxUniStreams non-negative stream count
		 * @return this builder
		 */
		public Builder maxUniStreams(long maxUniStreams) {
			if (maxUniStreams < 0) {
				throw new IllegalArgumentException("maxUniStreams must be non-negative");
			}
			this.maxUniStreams = maxUniStreams;
			return this;
		}

		/**
		 * Sets the initial connection-level receive flow-control window in bytes.
		 *
		 * @param initialMaxData positive byte count
		 * @return this builder
		 */
		public Builder initialMaxData(long initialMaxData) {
			if (initialMaxData <= 0) {
				throw new IllegalArgumentException("initialMaxData must be positive");
			}
			this.initialMaxData = initialMaxData;
			return this;
		}

		/**
		 * Sets the initial per-stream receive flow-control window in bytes.
		 *
		 * @param initialMaxStreamData positive byte count
		 * @return this builder
		 */
		public Builder initialMaxStreamData(long initialMaxStreamData) {
			if (initialMaxStreamData <= 0) {
				throw new IllegalArgumentException("initialMaxStreamData must be positive");
			}
			this.initialMaxStreamData = initialMaxStreamData;
			return this;
		}

		/**
		 * Sets the QUIC DATAGRAM send and receive queue capacities.
		 *
		 * @param capacity non-negative queue capacity ({@code 0} disables DATAGRAM support)
		 * @return this builder
		 */
		public Builder datagramQueueCapacity(int capacity) {
			if (capacity < 0) {
				throw new IllegalArgumentException("datagramQueueCapacity must be non-negative");
			}
			this.datagramQueueCapacity = capacity;
			return this;
		}

		/**
		 * Sets the per-stream Java read buffer high watermark in bytes.
		 *
		 * @param bytes positive byte count
		 * @return this builder
		 */
		public Builder streamReadBufferBytes(int bytes) {
			if (bytes <= 0) {
				throw new IllegalArgumentException("streamReadBufferBytes must be positive");
			}
			this.streamReadBufferBytes = bytes;
			return this;
		}

		/**
		 * Configures whether to require a verified Boson Ed25519 identity binding inside the
		 * peer's ephemeral TLS certificate in addition to signaling-exchanged SHA-256 fingerprint
		 * verification.
		 *
		 * @param require {@code true} to require and verify peer Ed25519 identity binding
		 * @return this builder
		 */
		public Builder requireIdentityBinding(boolean require) {
			this.requireIdentityBinding = require;
			return this;
		}

		/**
		 * Enables or disables RFC 8838 trickle ICE candidate exchange (default {@code true}).
		 *
		 * @param trickleIce {@code true} to trickle candidates as gathered
		 * @return this builder
		 */
		public Builder trickleIce(boolean trickleIce) {
			this.trickleIce = trickleIce;
			return this;
		}

		/**
		 * Enables or disables local host UDP sockets (default {@code true}). Set to {@code false}
		 * to force relay-only TURN gathering.
		 *
		 * @param enable {@code true} to bind local host sockets
		 * @return this builder
		 */
		public Builder enableHostCandidates(boolean enable) {
			this.enableHostCandidates = enable;
			return this;
		}

		/**
		 * Restricts local host socket binding to explicit concrete local IP addresses (useful for
		 * deterministic loopback tests or multi-homed hosts).
		 *
		 * @param addresses concrete local IP addresses
		 * @return this builder
		 */
		public Builder bindAddresses(List<InetAddress> addresses) {
			Objects.requireNonNull(addresses, "addresses");
			this.bindAddresses.clear();
			for (InetAddress address : addresses) {
				Objects.requireNonNull(address, "address");
				if (address.isAnyLocalAddress()) {
					throw new IllegalArgumentException("bindAddresses must contain concrete IPs, not wildcard");
				}
				this.bindAddresses.add(address);
			}
			return this;
		}

		/**
		 * Builds the immutable {@link DataChannelConfig}.
		 *
		 * @return the configuration
		 */
		public DataChannelConfig build() {
			return new DataChannelConfig(this);
		}
	}
}
