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

import java.net.InetSocketAddress;
import java.net.MalformedURLException;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.TimeUnit;
import java.util.function.Supplier;

import io.vertx.core.Future;
import io.vertx.core.Promise;
import io.vertx.core.Vertx;
import io.vertx.core.buffer.Buffer;
import io.vertx.core.http.HttpClient;
import io.vertx.core.http.HttpClientOptions;
import io.vertx.core.http.HttpClientRequest;
import io.vertx.core.http.HttpClientResponse;
import io.vertx.core.http.HttpMethod;
import io.vertx.core.http.RequestOptions;
import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import io.vertx.core.net.SocketAddress;
import io.vertx.core.net.TrustOptions;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import io.bosonnetwork.Id;
import io.bosonnetwork.crypto.HybridTrustManager;
import io.bosonnetwork.vertx.ContextualFuture;

/**
 * {@link IceServerProvider} that fetches ephemeral STUN/TURN credentials from a Boson super node's
 * TURN REST endpoint ({@code GET /v1/credentials}).
 *
 * <p>Authentication uses a bearer access token supplied asynchronously (for example,
 * {@code directorClient::getAccessToken}). Credentials are fetched fresh on every call and never
 * cached across sessions.
 */
public final class RestIceServerProvider implements IceServerProvider, AutoCloseable {
	private static final Logger log = LoggerFactory.getLogger(RestIceServerProvider.class);

	private static final String CREDENTIALS_PATH = "/v1/credentials";
	private static final long REQUEST_TIMEOUT_MS = TimeUnit.SECONDS.toMillis(15);
	private static final int MAX_RESPONSE_BYTES = 64 * 1024;
	private static final int MAX_ERROR_SNIPPET_CHARS = 256;

	private final Vertx vertx;
	private final HttpClient httpClient;
	private final String basePath;
	private final String host;
	private final int port;
	private final @Nullable SocketAddress serverOverride;
	private final Supplier<CompletableFuture<String>> accessTokenSupplier;
	private volatile boolean closed;

	private RestIceServerProvider(Builder builder) {
		this.vertx = builder.vertx;
		this.accessTokenSupplier = builder.accessTokenSupplier;

		URL url;
		try {
			url = new URL(builder.turnServiceUrl);
		} catch (MalformedURLException e) {
			throw new IllegalArgumentException("Invalid TURN service URL: " + builder.turnServiceUrl, e);
		}
		String protocol = url.getProtocol();
		if (!"https".equals(protocol) && !"http".equals(protocol)) {
			throw new IllegalArgumentException("TURN service URL must use http or https: " + builder.turnServiceUrl);
		}

		boolean ssl = "https".equals(protocol);
		this.host = Objects.requireNonNull(url.getHost());
		if (this.host.isEmpty()) {
			throw new IllegalArgumentException("TURN service URL must specify a non-empty host: " + builder.turnServiceUrl);
		}
		this.port = url.getPort() > 0 ? url.getPort() : url.getDefaultPort();
		this.basePath = url.getPath().replaceAll("/+$", "");
		this.serverOverride = builder.resolveToAddress != null
				? SocketAddress.inetSocketAddress(builder.resolveToAddress) : null;

		HttpClientOptions options = new HttpClientOptions()
				.setSsl(ssl)
				.setDefaultHost(host)
				.setDefaultPort(port)
				.setKeepAlive(true)
				.setKeepAliveTimeout(20)
				.setConnectTimeout(10_000)
				.setMaxRedirects(0);

		if (ssl) {
			options.setEnabledSecureTransportProtocols(Set.of("TLSv1.2", "TLSv1.3"));
			if (builder.nodeId != null) {
				options.setTrustOptions(TrustOptions.wrap(
						new HybridTrustManager(builder.nodeId.toString(), builder.nodeId.bytesUnsafe())));
			}
		}

		this.httpClient = vertx.createHttpClient(options);
	}

	/**
	 * Starts building a {@link RestIceServerProvider}.
	 *
	 * @param vertx               Vert.x instance
	 * @param turnServiceUrl      base URL of the Boson TURN credential service (e.g. {@code https://node.example/turn})
	 * @param accessTokenSupplier async supplier of a bearer access token with {@code aud = nodeId} and {@code scope = api:client}
	 * @return a new builder
	 */
	public static Builder builder(Vertx vertx, String turnServiceUrl,
			Supplier<CompletableFuture<String>> accessTokenSupplier) {
		return new Builder(vertx, turnServiceUrl, accessTokenSupplier);
	}

	@Override
	public CompletableFuture<List<IceServer>> getIceServers() {
		if (closed) {
			return CompletableFuture.failedFuture(
					new ChannelException(ChannelException.ErrorCode.CLOSED, "RestIceServerProvider is closed"));
		}

		CompletableFuture<String> tokenFuture;
		try {
			tokenFuture = Objects.requireNonNull(accessTokenSupplier.get(), "accessTokenSupplier returned null");
		} catch (RuntimeException e) {
			return CompletableFuture.failedFuture(
					new ChannelException(ChannelException.ErrorCode.TURN_ERROR,
							"Failed to obtain TURN access token: " + e.getMessage(), e));
		}

		return tokenFuture.handle((token, err) -> {
			if (err != null) {
				Throwable cause = (err instanceof CompletionException && err.getCause() != null)
						? err.getCause()
						: err;
				throw new CompletionException(new ChannelException(
						ChannelException.ErrorCode.TURN_ERROR,
						"Failed to obtain TURN access token: " + cause.getMessage(), cause));
			}
			if (token == null || token.isEmpty()) {
				throw new CompletionException(new ChannelException(
						ChannelException.ErrorCode.TURN_ERROR,
						"TURN access token supplier returned an empty token"));
			}
			return token;
		}).thenCompose(this::fetchWithToken);
	}

	private CompletableFuture<List<IceServer>> fetchWithToken(String accessToken) {
		if (closed) {
			return CompletableFuture.failedFuture(
					new ChannelException(ChannelException.ErrorCode.CLOSED, "RestIceServerProvider is closed"));
		}

		RequestOptions request = new RequestOptions()
				.setMethod(HttpMethod.GET)
				.setURI(basePath + CREDENTIALS_PATH)
				.setIdleTimeout(REQUEST_TIMEOUT_MS)
				.putHeader("Authorization", "Bearer " + accessToken)
				.putHeader("Accept", "application/json");
		if (serverOverride != null) {
			request.setServer(serverOverride).setHost(host).setPort(port);
		}

		Future<List<IceServer>> fut = ContextualFuture.callOnVertxThread(vertx, () ->
				httpClient.request(request)
						.compose(HttpClientRequest::send)
						.compose(RestIceServerProvider::readAndParseResponse))
				.recover(err -> {
					if (err instanceof ChannelException) {
						return Future.failedFuture(err);
					}
					return Future.failedFuture(new ChannelException(ChannelException.ErrorCode.TURN_ERROR,
							"TURN credential request failed: " + err.getMessage(), err));
				});

		return ContextualFuture.of(fut);
	}

	private static Future<List<IceServer>> readAndParseResponse(HttpClientResponse res) {
		String contentLengthHeader = res.getHeader("Content-Length");
		if (contentLengthHeader != null) {
			try {
				if (Long.parseLong(contentLengthHeader.trim()) > MAX_RESPONSE_BYTES) {
					res.exceptionHandler(ignored -> {});
					res.request().reset();
					return Future.failedFuture(new ChannelException(ChannelException.ErrorCode.TURN_ERROR,
							"TURN credential response exceeded maximum size (" + MAX_RESPONSE_BYTES + " bytes)"));
				}
			} catch (NumberFormatException ignored) {
				// Fall through to streaming byte count enforcement.
			}
		}

		Promise<Buffer> bodyPromise = Promise.promise();
		Buffer acc = Buffer.buffer();
		res.handler(chunk -> {
			if (bodyPromise.future().isComplete()) {
				return;
			}
			if (acc.length() + chunk.length() > MAX_RESPONSE_BYTES) {
				res.request().reset();
				bodyPromise.tryFail(new ChannelException(ChannelException.ErrorCode.TURN_ERROR,
						"TURN credential response exceeded maximum size (" + MAX_RESPONSE_BYTES + " bytes)"));
				return;
			}
			acc.appendBuffer(chunk);
		});
		res.exceptionHandler(bodyPromise::tryFail);
		res.endHandler(v -> bodyPromise.tryComplete(acc));
		res.resume();
		return bodyPromise.future().compose(body -> parseResponse(res.statusCode(), body));
	}

	private static Future<List<IceServer>> parseResponse(int statusCode, Buffer body) {
		if (body.length() > MAX_RESPONSE_BYTES) {
			return Future.failedFuture(new ChannelException(ChannelException.ErrorCode.TURN_ERROR,
					"TURN credential response exceeded maximum size (" + MAX_RESPONSE_BYTES + " bytes)"));
		}
		if (statusCode < 200 || statusCode >= 300) {
			String text = body.toString(StandardCharsets.UTF_8);
			if (text.length() > MAX_ERROR_SNIPPET_CHARS) {
				text = text.substring(0, MAX_ERROR_SNIPPET_CHARS) + "...";
			}
			return Future.failedFuture(new ChannelException(ChannelException.ErrorCode.TURN_ERROR,
					"TURN credential endpoint returned HTTP " + statusCode
							+ (text.isEmpty() ? "" : ": " + text)));
		}

		try {
			JsonObject json = new JsonObject(body);
			String username = json.getString("username");
			String password = json.getString("password");
			JsonArray uris = json.getJsonArray("uris");
			if (uris == null || uris.isEmpty()) {
				return Future.failedFuture(new ChannelException(ChannelException.ErrorCode.TURN_ERROR,
						"TURN credential response missing 'uris' array"));
			}

			List<IceServer> servers = new ArrayList<>(uris.size());
			for (int i = 0; i < uris.size(); i++) {
				Object item = uris.getValue(i);
				if (!(item instanceof String uri)) {
					continue;
				}
				try {
					servers.add(IceServer.parseUri(uri, username, password));
				} catch (IllegalArgumentException e) {
					// Ignore unsupported URI schemes (e.g. turns:) while keeping supported UDP/TCP entries.
					log.debug("Skipping unsupported ICE server URI '{}': {}", uri, e.getMessage());
				}
			}

			if (servers.isEmpty()) {
				return Future.failedFuture(new ChannelException(ChannelException.ErrorCode.TURN_ERROR,
						"TURN credential response contained no supported stun/turn URIs"));
			}
			return Future.succeededFuture(Collections.unmodifiableList(servers));
		} catch (RuntimeException e) {
			return Future.failedFuture(new ChannelException(ChannelException.ErrorCode.TURN_ERROR,
					"Malformed TURN credential response: " + e.getMessage(), e));
		}
	}

	/**
	 * Closes the underlying Vert.x HTTP client.
	 */
	@Override
	public void close() {
		if (closed) {
			return;
		}
		closed = true;
		httpClient.close();
	}

	/** Builder for {@link RestIceServerProvider}. */
	public static final class Builder {
		private final Vertx vertx;
		private final String turnServiceUrl;
		private final Supplier<CompletableFuture<String>> accessTokenSupplier;
		private @Nullable Id nodeId;
		private @Nullable InetSocketAddress resolveToAddress;

		private Builder(Vertx vertx, String turnServiceUrl,
				Supplier<CompletableFuture<String>> accessTokenSupplier) {
			this.vertx = Objects.requireNonNull(vertx, "vertx");
			this.turnServiceUrl = Objects.requireNonNull(turnServiceUrl, "turnServiceUrl");
			this.accessTokenSupplier = Objects.requireNonNull(accessTokenSupplier, "accessTokenSupplier");
		}

		/**
		 * Sets the Boson super node ID used to pin self-signed HTTPS certificates via
		 * {@link HybridTrustManager}.
		 *
		 * @param nodeId super node ID, or {@code null} for standard CA verification only
		 * @return this builder
		 */
		public Builder nodeId(@Nullable Id nodeId) {
			this.nodeId = nodeId;
			return this;
		}

		/**
		 * Connects to an explicit address instead of resolving the URL host via DNS, while keeping
		 * the URL host for the {@code Host} header, SNI, and certificate verification.
		 *
		 * @param resolveToAddress direct socket address override, or {@code null}
		 * @return this builder
		 */
		public Builder resolveToAddress(@Nullable InetSocketAddress resolveToAddress) {
			this.resolveToAddress = resolveToAddress;
			return this;
		}

		/**
		 * Builds the {@link RestIceServerProvider}.
		 *
		 * @return a new fetcher instance
		 */
		public RestIceServerProvider build() {
			return new RestIceServerProvider(this);
		}
	}
}
