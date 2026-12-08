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

import java.util.Locale;
import java.util.Objects;

import org.jspecify.annotations.Nullable;

import io.bosonnetwork.ice.TransportType;

/**
 * Immutable STUN or TURN server descriptor used during ICE candidate gathering.
 */
public final class IceServer {
	/** Default STUN/TURN port (RFC 8489 / RFC 8656). */
	public static final int DEFAULT_PORT = 3478;

	private final String host;
	private final int port;
	private final TransportType transport;
	private final boolean turn;
	private final @Nullable String username;
	private final @Nullable String password;

	private IceServer(String host, int port, TransportType transport, boolean turn,
			@Nullable String username, @Nullable String password) {
		if (Objects.requireNonNull(host, "host").isEmpty()) {
			throw new IllegalArgumentException("host must be non-empty");
		}
		if (port <= 0 || port > 65535) {
			throw new IllegalArgumentException("port out of range: " + port);
		}
		this.host = host;
		this.port = port;
		this.transport = Objects.requireNonNull(transport, "transport");
		this.turn = turn;
		if (turn) {
			if (username == null || username.isEmpty() || password == null || password.isEmpty()) {
				throw new IllegalArgumentException("TURN server requires non-empty username and password");
			}
			this.username = username;
			this.password = password;
		} else {
			this.username = null;
			this.password = null;
		}
	}

	/**
	 * Creates a STUN server descriptor over UDP.
	 *
	 * @param host server hostname or IP literal
	 * @param port server port
	 * @return a STUN server descriptor
	 */
	public static IceServer stun(String host, int port) {
		return new IceServer(host, port, TransportType.UDP, false, null, null);
	}

	/**
	 * Creates a STUN server descriptor with an explicit transport protocol.
	 *
	 * @param host      server hostname or IP literal
	 * @param port      server port
	 * @param transport UDP or TCP
	 * @return a STUN server descriptor
	 */
	public static IceServer stun(String host, int port, TransportType transport) {
		return new IceServer(host, port, transport, false, null, null);
	}

	/**
	 * Creates a TURN server descriptor with long-term credentials.
	 *
	 * @param host      server hostname or IP literal
	 * @param port      server port
	 * @param transport client-to-TURN transport (UDP or TCP)
	 * @param username  TURN username
	 * @param password  TURN password
	 * @return a TURN server descriptor
	 */
	public static IceServer turn(String host, int port, TransportType transport,
			String username, String password) {
		return new IceServer(host, port, transport, true, username, password);
	}

	/**
	 * Parses a standard RFC 7064 / RFC 7065 {@code stun:} or {@code turn:} URI into an
	 * {@link IceServer}.
	 *
	 * <p>Supported forms:
	 * <ul>
	 *   <li>{@code stun:host} or {@code stun:host:port} (IPv6 literals bracketed, e.g. {@code stun:[::1]:3478})</li>
	 *   <li>{@code turn:host[:port][?transport=udp|tcp]}</li>
	 * </ul>
	 *
	 * @param uri      the STUN or TURN URI
	 * @param username TURN username (required for {@code turn:} URIs, ignored for {@code stun:})
	 * @param password TURN password (required for {@code turn:} URIs, ignored for {@code stun:})
	 * @return the parsed server descriptor
	 * @throws IllegalArgumentException if the URI is malformed or uses an unsupported scheme/transport
	 */
	public static IceServer parseUri(String uri, @Nullable String username, @Nullable String password) {
		Objects.requireNonNull(uri, "uri");
		int colon = uri.indexOf(':');
		if (colon <= 0) {
			throw new IllegalArgumentException("Missing scheme in ICE server URI: " + uri);
		}
		String scheme = uri.substring(0, colon).toLowerCase(Locale.ROOT);
		boolean isTurn;
		if ("stun".equals(scheme)) {
			isTurn = false;
		} else if ("turn".equals(scheme)) {
			isTurn = true;
		} else {
			throw new IllegalArgumentException("Unsupported ICE server URI scheme: " + scheme);
		}

		String remainder = uri.substring(colon + 1);
		if (remainder.startsWith("//")) {
			remainder = remainder.substring(2);
		}

		String hostPort = remainder;
		String query = null;
		int qIdx = remainder.indexOf('?');
		if (qIdx >= 0) {
			hostPort = remainder.substring(0, qIdx);
			query = remainder.substring(qIdx + 1);
		}

		TransportType transport = TransportType.UDP;
		if (query != null && !query.isEmpty()) {
			String[] params = query.split("&");
			for (String param : params) {
				int eq = param.indexOf('=');
				if (eq <= 0) {
					continue;
				}
				String key = param.substring(0, eq).toLowerCase(Locale.ROOT);
				String val = param.substring(eq + 1).toLowerCase(Locale.ROOT);
				if ("transport".equals(key)) {
					if ("udp".equals(val)) {
						transport = TransportType.UDP;
					} else if ("tcp".equals(val)) {
						transport = TransportType.TCP;
					} else {
						throw new IllegalArgumentException("Unsupported ICE transport: " + val);
					}
				}
			}
		}

		String host;
		int port = DEFAULT_PORT;
		if (hostPort.startsWith("[")) {
			int closeBracket = hostPort.indexOf(']');
			if (closeBracket <= 1) {
				throw new IllegalArgumentException("Malformed IPv6 host in URI: " + uri);
			}
			host = hostPort.substring(1, closeBracket);
			String after = hostPort.substring(closeBracket + 1);
			if (!after.isEmpty()) {
				if (!after.startsWith(":")) {
					throw new IllegalArgumentException("Unexpected trailing characters in URI: " + uri);
				}
				port = parsePort(after.substring(1), uri);
			}
		} else {
			int firstColon = hostPort.indexOf(':');
			int lastColon = hostPort.lastIndexOf(':');
			if (firstColon != lastColon) {
				throw new IllegalArgumentException("IPv6 host must be enclosed in brackets in URI: " + uri);
			}
			if (lastColon >= 0) {
				host = hostPort.substring(0, lastColon);
				port = parsePort(hostPort.substring(lastColon + 1), uri);
			} else {
				host = hostPort;
			}
		}

		if (host.isEmpty()) {
			throw new IllegalArgumentException("Empty host in ICE server URI: " + uri);
		}
		return isTurn
				? turn(host, port, transport, username == null ? "" : username, password == null ? "" : password)
				: stun(host, port, transport);
	}

	private static int parsePort(String portText, String uri) {
		try {
			int p = Integer.parseInt(portText);
			if (p <= 0 || p > 65535) {
				throw new IllegalArgumentException("Port out of range in URI: " + uri);
			}
			return p;
		} catch (NumberFormatException e) {
			throw new IllegalArgumentException("Invalid port in URI: " + uri, e);
		}
	}

	/** @return server hostname or IP address literal */
	public String getHost() {
		return host;
	}

	/** @return server port */
	public int getPort() {
		return port;
	}

	/** @return transport protocol (UDP or TCP) */
	public TransportType getTransport() {
		return transport;
	}

	/** @return {@code true} for TURN relay servers, {@code false} for STUN servers */
	public boolean isTurn() {
		return turn;
	}

	/** @return TURN credential username, or {@code null} for STUN */
	public @Nullable String getUsername() {
		return username;
	}

	/** @return TURN credential password, or {@code null} for STUN */
	public @Nullable String getPassword() {
		return password;
	}

	@Override
	public boolean equals(Object other) {
		if (this == other)
			return true;

		if (other instanceof IceServer that)
			return port == that.port
					&& turn == that.turn
					&& host.equals(that.host)
					&& transport == that.transport
					&& Objects.equals(username, that.username)
					&& Objects.equals(password, that.password);

		return false;
	}

	@Override
	public int hashCode() {
		return Objects.hash(host, port, transport, turn, username, password);
	}

	@Override
	public String toString() {
		return (turn ? "turn:" : "stun:") + host + ":" + port + "?transport="
				+ transport.name().toLowerCase(Locale.ROOT);
	}
}
