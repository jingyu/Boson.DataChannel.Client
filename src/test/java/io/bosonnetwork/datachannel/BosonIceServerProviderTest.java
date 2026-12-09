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
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CompletionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import io.vertx.core.Future;
import io.vertx.core.Vertx;
import io.vertx.core.buffer.Buffer;
import io.vertx.core.http.HttpHeaders;
import io.vertx.core.http.HttpServer;
import io.vertx.core.http.HttpServerOptions;
import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import io.vertx.core.net.PemKeyCertOptions;
import io.vertx.ext.auth.authentication.TokenCredentials;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import io.bosonnetwork.Id;
import io.bosonnetwork.crypto.CryptoIdentity;
import io.bosonnetwork.ice.TransportType;
import io.bosonnetwork.service.AccessScope;
import io.bosonnetwork.service.ClientContext;
import io.bosonnetwork.service.Principal;
import io.bosonnetwork.web.ClientProvider;
import io.bosonnetwork.web.CwtAuth;
import io.bosonnetwork.web.CwtAuthOptions;
import io.bosonnetwork.web.HttpDate;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class BosonIceServerProviderTest {
	private Vertx vertx = Vertx.vertx();
	private CryptoIdentity node = new CryptoIdentity();
	private CryptoIdentity peer = new CryptoIdentity();
	private CwtAuth auth;
	private HttpServer server;

	@AfterEach
	void tearDown() throws Exception {
		if (server != null) {
			server.close().toCompletionStage().toCompletableFuture().get(5, TimeUnit.SECONDS);
		}
		vertx.close().toCompletionStage().toCompletableFuture().get(5, TimeUnit.SECONDS);
	}

	@Test
	void fetchesFreshCredentialsPerCallAndParsesUris() throws Exception {
		AtomicInteger calls = new AtomicInteger();
		AtomicReference<Id> authedUserId = new AtomicReference<>();
		AtomicReference<Id> authedClientId = new AtomicReference<>();
		AtomicReference<String> authedScope = new AtomicReference<>();
		Id userId = new CryptoIdentity().getId();
		CryptoIdentity device = new CryptoIdentity();

		auth = CwtAuth.create(new CwtAuthOptions()
				.setIdentity(node)
				.setExpectedAudience(peer.getId())
				.setDefaultScope(AccessScope.CLIENT.toString())
				.setClientProvider(new ClientProvider() {
					ClientContext ctx = ClientContext.allowAll(node);

					@Override
					public Future<Optional<Principal>> getUser(Id id) {
						return Future.fromCompletionStage(ctx.getUser(id)).map(ou -> ou.map(u -> u));
					}

					@Override
					public Future<Optional<Principal>> getClient(Id id, Id clientId) {
						return Future.fromCompletionStage(ctx.getDevice(id, clientId)).map(od -> od.map(d -> d));
					}
				}));

		server = vertx.createHttpServer().requestHandler(req -> {
			if (!"/turn/v1/credentials".equals(req.path())) {
				req.response().setStatusCode(404).end();
				return;
			}
			String authHeader = req.getHeader(HttpHeaders.AUTHORIZATION);
			if (authHeader == null || !authHeader.startsWith("Bearer ")) {
				req.response().setStatusCode(401).end("missing bearer token");
				return;
			}
			String token = authHeader.substring("Bearer ".length());
			auth.authenticate(new TokenCredentials(token)).onComplete(ar -> {
				if (ar.failed()) {
					req.response().setStatusCode(401).end(ar.cause().getMessage());
					return;
				}
				authedUserId.set(ar.result().get("userId"));
				authedClientId.set(ar.result().get("clientId"));
				authedScope.set(ar.result().get("scope"));
				int n = calls.incrementAndGet();
				JsonObject body = new JsonObject()
						.put("username", "170000000" + n + ":peer")
						.put("password", "secret-" + n)
						.put("ttl", 43200)
						.put("uris", new JsonArray()
								.add("stun:turn.example.com:3478")
								.add("turn:turn.example.com:3478?transport=udp")
								.add("turn:[2001:db8::1]:3479?transport=tcp")
								.add("turns:turn.example.com:5349?transport=tcp"));
				req.response()
						.putHeader(HttpHeaders.CONTENT_TYPE, "application/json")
						.end(body.encode());
			});
		}).listen(0, "127.0.0.1").toCompletionStage().toCompletableFuture().get(5, TimeUnit.SECONDS);

		String url = "http://127.0.0.1:" + server.actualPort() + "/turn";
		try (BosonIceServerProvider provider = BosonIceServerProvider.builder(vertx)
				.userId(userId)
				.deviceIdentity(device)
				.turnServicePeerId(peer.getId())
				.turnServiceUrl(url)
				.build()) {

			List<IceServer> first = provider.getIceServers().get(5, TimeUnit.SECONDS);
			assertEquals(userId, authedUserId.get());
			assertEquals(device.getId(), authedClientId.get());
			assertEquals(AccessScope.CLIENT.toString(), authedScope.get());
			assertEquals(3, first.size());

			assertFalse(first.get(0).isTurn());
			assertEquals("turn.example.com", first.get(0).getHost());
			assertEquals(3478, first.get(0).getPort());
			assertEquals(TransportType.UDP, first.get(0).getTransport());

			assertTrue(first.get(1).isTurn());
			assertEquals(TransportType.UDP, first.get(1).getTransport());
			assertEquals("1700000001:peer", first.get(1).getUsername());
			assertEquals("secret-1", first.get(1).getPassword());

			assertTrue(first.get(2).isTurn());
			assertEquals("2001:db8::1", first.get(2).getHost());
			assertEquals(3479, first.get(2).getPort());
			assertEquals(TransportType.TCP, first.get(2).getTransport());

			// Second call must hit the endpoint again for fresh TURN credentials (never cached).
			List<IceServer> second = provider.getIceServers().get(5, TimeUnit.SECONDS);
			assertEquals(2, calls.get());
			assertEquals("secret-2", second.get(1).getPassword());
		}
	}

	@Test
	void retriesOnceOn401ClockSkew() throws Exception {
		AtomicInteger calls = new AtomicInteger();
		AtomicReference<String> firstToken = new AtomicReference<>();
		AtomicReference<String> secondToken = new AtomicReference<>();
		String skewedServerDate = HttpDate.format(Instant.now().plusSeconds(3600));

		server = vertx.createHttpServer().requestHandler(req -> {
			String authHeader = req.getHeader(HttpHeaders.AUTHORIZATION);
			int n = calls.incrementAndGet();
			if (n == 1) {
				firstToken.set(authHeader);
				req.response()
						.setStatusCode(401)
						.putHeader(HttpHeaders.DATE, skewedServerDate)
						.end("token expired");
				return;
			}
			secondToken.set(authHeader);
			JsonObject body = new JsonObject()
					.put("username", "u-skew")
					.put("password", "p-skew")
					.put("uris", new JsonArray().add("turn:relay.example.com:3478?transport=udp"));
			req.response()
					.putHeader(HttpHeaders.CONTENT_TYPE, "application/json")
					.end(body.encode());
		}).listen(0, "127.0.0.1").toCompletionStage().toCompletableFuture().get(5, TimeUnit.SECONDS);

		String url = "http://127.0.0.1:" + server.actualPort();
		try (BosonIceServerProvider provider = BosonIceServerProvider.builder(vertx)
				.userId(new CryptoIdentity().getId())
				.deviceIdentity(new CryptoIdentity())
				.turnServicePeerId(peer.getId())
				.turnServiceUrl(url)
				.build()) {
			List<IceServer> servers = provider.getIceServers().get(5, TimeUnit.SECONDS);
			assertEquals(2, calls.get());
			assertNotNull(firstToken.get());
			assertNotNull(secondToken.get());
			assertNotEquals(firstToken.get(), secondToken.get(),
					"Clock-skew retry must issue a fresh token adjusted to the server Date header");
			assertEquals(1, servers.size());
			assertEquals("u-skew", servers.get(0).getUsername());
		}
	}

	@Test
	void mapsHttpErrorToTurnErrorAndRejectsWhenClosed() throws Exception {
		server = vertx.createHttpServer().requestHandler(req ->
				req.response().setStatusCode(401).end("unauthorized")
		).listen(0, "127.0.0.1").toCompletionStage().toCompletableFuture().get(5, TimeUnit.SECONDS);

		String url = "http://127.0.0.1:" + server.actualPort();
		BosonIceServerProvider provider = BosonIceServerProvider.builder(vertx)
				.userId(new CryptoIdentity().getId())
				.deviceIdentity(new CryptoIdentity() {
					@Override
					public byte[] sign(byte[] data) {
						return "Bad token".getBytes(StandardCharsets.UTF_8);
					}
				})
				.turnServicePeerId(peer.getId())
				.turnServiceUrl(url)
				.build();

		CompletionException ex = assertThrows(CompletionException.class,
				() -> provider.getIceServers().join());
		assertInstanceOf(ChannelException.class, ex.getCause());
		assertEquals(ChannelException.ErrorCode.TURN_ERROR, ((ChannelException) ex.getCause()).getCode());

		provider.close();
		CompletionException closedEx = assertThrows(CompletionException.class,
				() -> provider.getIceServers().join());
		assertInstanceOf(ChannelException.class, closedEx.getCause());
		assertEquals(ChannelException.ErrorCode.CLOSED, ((ChannelException) closedEx.getCause()).getCode());

		try (BosonIceServerProvider failedTokenProvider = BosonIceServerProvider.builder(vertx)
				.userId(new CryptoIdentity().getId())
				.deviceIdentity(new CryptoIdentity() {
					@Override
					public byte[] sign(byte[] data) {
						throw new IllegalStateException("token boom");
					}
				})
				.turnServicePeerId(peer.getId())
				.turnServiceUrl(url)
				.build();
			 BosonIceServerProvider emptyTokenProvider = BosonIceServerProvider.builder(vertx)
					 .userId(new CryptoIdentity().getId())
					 .deviceIdentity(new CryptoIdentity() {
						 @Override
						 public byte[] sign(byte[] data) {
							 return new byte[64];
						 }
					 })
					 .turnServicePeerId(peer.getId())
					 .turnServiceUrl(url)
					 .build()) {
			CompletionException failedTokenEx = assertThrows(CompletionException.class,
					() -> failedTokenProvider.getIceServers().join());
			assertInstanceOf(ChannelException.class, failedTokenEx.getCause());
			assertEquals(ChannelException.ErrorCode.TURN_ERROR,
					((ChannelException) failedTokenEx.getCause()).getCode());

			CompletionException emptyTokenEx = assertThrows(CompletionException.class,
					() -> emptyTokenProvider.getIceServers().join());
			assertInstanceOf(ChannelException.class, emptyTokenEx.getCause());
			assertEquals(ChannelException.ErrorCode.TURN_ERROR,
					((ChannelException) emptyTokenEx.getCause()).getCode());
		}
	}

	@Test
	void validatesHostTruncatesErrorTextAndCapsResponseSize() throws Exception {
		assertThrows(IllegalArgumentException.class, () -> BosonIceServerProvider.builder(vertx)
				.userId(Id.random())
				.deviceIdentity(new CryptoIdentity())
				.turnServicePeerId(Id.random())
				.turnServiceUrl("https:///turn")
				.build());

		String longErr = "E".repeat(1000);
		String hugeBody = "X".repeat(70 * 1024);
		server = vertx.createHttpServer().requestHandler(req -> {
			if (req.path().startsWith("/err")) {
				req.response().setStatusCode(500).end(longErr);
			} else if (req.path().startsWith("/chunked")) {
				var resp = req.response().setStatusCode(200).setChunked(true);
				resp.write("A".repeat(40 * 1024));
				resp.end("B".repeat(40 * 1024));
			} else {
				req.response().setStatusCode(200).end(hugeBody);
			}
		}).listen(0, "127.0.0.1").toCompletionStage().toCompletableFuture().get(5, TimeUnit.SECONDS);

		try (BosonIceServerProvider errFetcher = BosonIceServerProvider.builder(vertx)
				.userId(new CryptoIdentity().getId())
				.deviceIdentity(new CryptoIdentity())
				.turnServicePeerId(peer.getId())
				.turnServiceUrl("http://127.0.0.1:" + server.actualPort() + "/err")
				.build();
			 BosonIceServerProvider hugeFetcher = BosonIceServerProvider.builder(vertx)
					 .userId(new CryptoIdentity().getId())
					 .deviceIdentity(new CryptoIdentity())
					 .turnServicePeerId(peer.getId())
					 .turnServiceUrl("http://127.0.0.1:" + server.actualPort() + "/huge")
					 .build();
			 BosonIceServerProvider chunkedFetcher = BosonIceServerProvider.builder(vertx)
					 .userId(new CryptoIdentity().getId())
					 .deviceIdentity(new CryptoIdentity())
					 .turnServicePeerId(peer.getId())
					 .turnServiceUrl("http://127.0.0.1:" + server.actualPort() + "/chunked")
					 .build()) {

			CompletionException errEx = assertThrows(CompletionException.class, () -> errFetcher.getIceServers().join());
			assertInstanceOf(ChannelException.class, errEx.getCause());
			assertTrue(errEx.getCause().getMessage().length() < 400,
					"Error snippet must be truncated: " + errEx.getCause().getMessage().length());

			CompletionException hugeEx = assertThrows(CompletionException.class, () -> hugeFetcher.getIceServers().join());
			assertInstanceOf(ChannelException.class, hugeEx.getCause());
			assertEquals(ChannelException.ErrorCode.TURN_ERROR, ((ChannelException) hugeEx.getCause()).getCode());

			CompletionException chunkedEx = assertThrows(CompletionException.class, () -> chunkedFetcher.getIceServers().join());
			assertInstanceOf(ChannelException.class, chunkedEx.getCause());
			assertEquals(ChannelException.ErrorCode.TURN_ERROR, ((ChannelException) chunkedEx.getCause()).getCode());
		}
	}

	@Test
	void supportsHttpsWithHybridTrustManagerAndResolveToAddress() throws Exception {
		ChannelCertificate serviceCert = ChannelCertificate.generate(peer.getKeyPair().privateKey());

		PemKeyCertOptions keyCert = new PemKeyCertOptions()
				.setCertValue(Buffer.buffer(serviceCert.getCertPem()))
				.setKeyValue(Buffer.buffer(serviceCert.getPrivateKeyPem()));

		server = vertx.createHttpServer(new HttpServerOptions().setSsl(true).setKeyCertOptions(keyCert))
				.requestHandler(req -> {
					JsonObject body = new JsonObject()
							.put("username", "u1")
							.put("password", "p1")
							.put("uris", new JsonArray().add("turn:relay.example.com:3478?transport=udp"));
					req.response().putHeader("Content-Type", "application/json").end(body.encode());
				})
				.listen(0, "127.0.0.1")
				.toCompletionStage()
				.toCompletableFuture()
				.get(5, TimeUnit.SECONDS);

		// Connect via resolveToAddress to 127.0.0.1 while keeping synthetic hostname in the URL.
		String url = "https://turn.boson.invalid:" + server.actualPort();
		try (BosonIceServerProvider fetcher = BosonIceServerProvider.builder(vertx)
				.userId(new CryptoIdentity().getId())
				.deviceIdentity(new CryptoIdentity())
				.turnServicePeerId(peer.getId())
				.turnServiceUrl(url)
				.resolveToAddress(new InetSocketAddress("127.0.0.1", server.actualPort()))
				.build()) {
			List<IceServer> servers = fetcher.getIceServers().get(5, TimeUnit.SECONDS);
			assertEquals(1, servers.size());
			assertEquals("relay.example.com", servers.get(0).getHost());
		}

		// Wrong turnServicePeerId must be rejected by HybridTrustManager.
		try (BosonIceServerProvider wrongFetcher = BosonIceServerProvider.builder(vertx)
				.userId(new CryptoIdentity().getId())
				.deviceIdentity(new CryptoIdentity())
				.turnServicePeerId(Id.random())
				.turnServiceUrl(url)
				.resolveToAddress(new InetSocketAddress("127.0.0.1", server.actualPort()))
				.build()) {
			CompletionException ex = assertThrows(CompletionException.class, () -> wrongFetcher.getIceServers().join());
			assertInstanceOf(ChannelException.class, ex.getCause());
			assertEquals(ChannelException.ErrorCode.TURN_ERROR, ((ChannelException) ex.getCause()).getCode());
		}
	}
}
