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
import java.util.concurrent.TimeUnit;

import io.vertx.core.Future;
import io.vertx.core.Promise;
import io.vertx.core.Vertx;
import io.vertx.core.buffer.Buffer;
import io.vertx.core.http.HttpClient;
import io.vertx.core.http.HttpClientOptions;
import io.vertx.core.http.HttpClientRequest;
import io.vertx.core.http.HttpClientResponse;
import io.vertx.core.http.HttpHeaders;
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
import io.bosonnetwork.Identity;
import io.bosonnetwork.crypto.HybridTrustManager;
import io.bosonnetwork.service.AccessScope;
import io.bosonnetwork.vertx.ContextualFuture;
import io.bosonnetwork.web.HttpDate;
import io.bosonnetwork.web.client.AccessTokenSource;
import io.bosonnetwork.web.client.SelfIssuedAccessTokens;

/**
 * {@link IceServerProvider} that fetches ephemeral STUN/TURN credentials from a Boson super node's
 * TURN REST endpoint ({@code GET /v1/credentials}).
 *
 * <p>Authentication uses short-lived CWT bearer tokens self-issued by {@code deviceIdentity} on
 * behalf of {@code userId} for audience {@code turnServicePeerId} ({@link SelfIssuedAccessTokens}),
 * automatically retrying once on HTTP 401 clock skew using the server {@code Date} header. HTTPS
 * connections pin self-signed certificates to {@code turnServicePeerId} via
 * {@link HybridTrustManager}. Credentials are fetched fresh on every call and never cached across
 * sessions.
 */
public final class BosonIceServerProvider implements IceServerProvider, AutoCloseable {
	private static final Logger log = LoggerFactory.getLogger(BosonIceServerProvider.class);

	private static final String CREDENTIALS_PATH = "/v1/credentials";
	private static final long REQUEST_TIMEOUT_MS = TimeUnit.SECONDS.toMillis(15);
	private static final int MAX_RESPONSE_BYTES = 64 * 1024;
	private static final int MAX_ERROR_SNIPPET_CHARS = 256;

	private final VertxContext context;
	private final HttpClient httpClient;
	private final String basePath;
	private final String host;
	private final int port;
	private final @Nullable SocketAddress serverOverride;
	private final AccessTokenSource tokenSource;
	private volatile boolean closed;

	private BosonIceServerProvider(Builder builder) {
		this.context = VertxContext.ofCurrentOrNew(builder.vertx);

		Objects.requireNonNull(builder.userId, "User ID must be set");
		Objects.requireNonNull(builder.deviceIdentity, "Device identity must be set");
		Objects.requireNonNull(builder.turnServicePeerId, "TURN service peer ID must be set");
		Objects.requireNonNull(builder.turnServiceUrl, "TURN service URL must be set");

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
			options.setTrustOptions(TrustOptions.wrap(new HybridTrustManager(
					builder.turnServicePeerId.toString(), builder.turnServicePeerId.bytesUnsafe())));
		}

		tokenSource = SelfIssuedAccessTokens.builder(builder.deviceIdentity)
				.subject(builder.userId)
				.clientId(builder.deviceIdentity.getId())
				.scope(AccessScope.CLIENT)
				.audience(builder.turnServicePeerId)
				.logger(log)
				.build();

		this.httpClient = context.vertx().createHttpClient(options);
	}

	/**
	 * Starts building a {@link BosonIceServerProvider}.
	 *
	 * @param vertx Vert.x instance
	 * @return a new builder
	 */
	public static Builder builder(Vertx vertx) {
		return new Builder(vertx);
	}

	@Override
	public CompletableFuture<List<IceServer>> getIceServers() {
		if (closed) {
			return ContextualFuture.failedFuture(
					new ChannelException(ChannelException.ErrorCode.CLOSED, "BosonIceServerProvider is closed"));
		}

		return ContextualFuture.ofCaller(context.callOnContext(() ->
				nextToken().compose(token -> sendRequest(token).compose(res -> {
					// A 401 refusal that blames our clock is retried once with a clock-adjusted token.
					if (res.statusCode() != 401
							|| !tokenSource.rejected(token, HttpDate.parse(res.getHeader(HttpHeaders.DATE)))) {
						return readAndParseResponse(res);
					}
					res.exceptionHandler(ignored -> {});
					res.body().onComplete(ignored -> {});
					return nextToken().compose(fresh -> sendRequest(fresh)
							.compose(this::readAndParseResponse));
				}))
				.recover(err -> {
					if (err instanceof ChannelException) {
						return context.failedFuture(err);
					}
					return context.failedFuture(new ChannelException(ChannelException.ErrorCode.TURN_ERROR,
							"TURN credential request failed: " + err.getMessage(), err));
				})));
	}

	private Future<String> nextToken() {
		if (closed) {
			return context.failedFuture(
					new ChannelException(ChannelException.ErrorCode.CLOSED, "BosonIceServerProvider is closed"));
		}
		return tokenSource.token().transform(ar -> ar.succeeded()
				? context.succeededFuture(ar.result())
				: context.failedFuture(new ChannelException(
						ChannelException.ErrorCode.TURN_ERROR,
						"Failed to obtain TURN access token: " + ar.cause().getMessage(), ar.cause())));
	}

	private Future<HttpClientResponse> sendRequest(String accessToken) {
		if (closed) {
			return context.failedFuture(
					new ChannelException(ChannelException.ErrorCode.CLOSED, "BosonIceServerProvider is closed"));
		}

		RequestOptions request = new RequestOptions()
				.setMethod(HttpMethod.GET)
				.setURI(basePath + CREDENTIALS_PATH)
				.setIdleTimeout(REQUEST_TIMEOUT_MS)
				.putHeader(HttpHeaders.AUTHORIZATION, "Bearer " + accessToken)
				.putHeader(HttpHeaders.ACCEPT, "application/json");
		if (serverOverride != null) {
			request.setServer(serverOverride).setHost(host).setPort(port);
		}

		return httpClient.request(request).compose(HttpClientRequest::send);
	}

	private Future<List<IceServer>> readAndParseResponse(HttpClientResponse res) {
		String contentLengthHeader = res.getHeader("Content-Length");
		if (contentLengthHeader != null) {
			try {
				if (Long.parseLong(contentLengthHeader.trim()) > MAX_RESPONSE_BYTES) {
					res.exceptionHandler(ignored -> {});
					res.request().reset();
					return context.failedFuture(new ChannelException(ChannelException.ErrorCode.TURN_ERROR,
							"TURN credential response exceeded maximum size (" + MAX_RESPONSE_BYTES + " bytes)"));
				}
			} catch (NumberFormatException ignored) {
				// Fall through to streaming byte count enforcement.
			}
		}

		Promise<Buffer> bodyPromise = context.promise();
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

	private Future<List<IceServer>> parseResponse(int statusCode, Buffer body) {
		if (body.length() > MAX_RESPONSE_BYTES) {
			return context.failedFuture(new ChannelException(ChannelException.ErrorCode.TURN_ERROR,
					"TURN credential response exceeded maximum size (" + MAX_RESPONSE_BYTES + " bytes)"));
		}
		if (statusCode < 200 || statusCode >= 300) {
			String text = body.toString(StandardCharsets.UTF_8);
			if (text.length() > MAX_ERROR_SNIPPET_CHARS) {
				text = text.substring(0, MAX_ERROR_SNIPPET_CHARS) + "...";
			}
			return context.failedFuture(new ChannelException(ChannelException.ErrorCode.TURN_ERROR,
					"TURN credential endpoint returned HTTP " + statusCode
							+ (text.isEmpty() ? "" : ": " + text)));
		}

		try {
			JsonObject json = new JsonObject(body);
			String username = json.getString("username");
			String password = json.getString("password");
			JsonArray uris = json.getJsonArray("uris");
			if (uris == null || uris.isEmpty()) {
				return context.failedFuture(new ChannelException(ChannelException.ErrorCode.TURN_ERROR,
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
				return context.failedFuture(new ChannelException(ChannelException.ErrorCode.TURN_ERROR,
						"TURN credential response contained no supported stun/turn URIs"));
			}
			return context.succeededFuture(Collections.unmodifiableList(servers));
		} catch (RuntimeException e) {
			return context.failedFuture(new ChannelException(ChannelException.ErrorCode.TURN_ERROR,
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
		context.runOnContext(httpClient::close);
	}

	/** Builder for {@link BosonIceServerProvider}. */
	public static final class Builder {
		private final Vertx vertx;
		private @Nullable Id userId;
		private @Nullable Identity deviceIdentity;
		private @Nullable Id turnServicePeerId;
		private @Nullable String turnServiceUrl;
		private @Nullable InetSocketAddress resolveToAddress;

		private Builder(Vertx vertx) {
			this.vertx = Objects.requireNonNull(vertx, "vertx");
		}

		/**
		 * Sets the Boson user ID used as the CWT {@code sub} claim.
		 *
		 * @param userId Boson user ID
		 * @return this builder
		 */
		public Builder userId(Id userId) {
			this.userId = Objects.requireNonNull(userId);
			return this;
		}

		/**
		 * Sets the local device identity used to sign self-issued CWT bearer tokens.
		 *
		 * @param deviceIdentity local device identity
		 * @return this builder
		 */
		public Builder deviceIdentity(Identity deviceIdentity) {
			this.deviceIdentity = Objects.requireNonNull(deviceIdentity);
			return this;
		}

		/**
		 * Sets the TURN service peer ID used as the CWT {@code aud} claim and for
		 * {@link HybridTrustManager} TLS certificate pinning.
		 *
		 * @param turnServicePeerId TURN service peer ID
		 * @return this builder
		 */
		public Builder turnServicePeerId(Id turnServicePeerId) {
			this.turnServicePeerId = Objects.requireNonNull(turnServicePeerId);
			return this;
		}

		/**
		 * Sets the base HTTP or HTTPS URL of the Boson TURN credential service
		 * (for example, {@code https://node.example.com/turn}).
		 *
		 * @param turnServiceUrl TURN service base URL
		 * @return this builder
		 */
		public Builder turnServiceUrl(String turnServiceUrl) {
			this.turnServiceUrl = Objects.requireNonNull(turnServiceUrl);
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
		 * Builds the {@link BosonIceServerProvider}.
		 *
		 * @return a new provider instance
		 */
		public BosonIceServerProvider build() {
			return new BosonIceServerProvider(this);
		}
	}
}
