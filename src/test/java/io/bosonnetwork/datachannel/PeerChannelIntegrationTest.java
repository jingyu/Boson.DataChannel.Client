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

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BiConsumer;
import java.util.function.BiFunction;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import io.vertx.core.Vertx;
import io.vertx.core.buffer.Buffer;
import io.vertx.core.datagram.DatagramSocket;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import io.bosonnetwork.Id;
import io.bosonnetwork.crypto.Signature;
import io.bosonnetwork.ice.CandidateType;
import io.bosonnetwork.ice.SelectedPair;
import io.bosonnetwork.ice.TransportType;

class PeerChannelIntegrationTest {
	private Vertx vertx;
	private final java.util.List<InMemorySignalingBus> buses = new java.util.ArrayList<>();

	@BeforeEach
	void setUp() {
		vertx = Vertx.vertx();
		buses.clear();
	}

	@AfterEach
	void tearDown() throws Exception {
		for (InMemorySignalingBus bus : buses) {
			bus.close();
		}
		buses.clear();
		vertx.close().toCompletionStage().toCompletableFuture().get(5, TimeUnit.SECONDS);
	}

	private InMemorySignalingBus newBus() {
		InMemorySignalingBus bus = new InMemorySignalingBus();
		buses.add(bus);
		return bus;
	}

	private InMemorySignalingBus newBus(BiFunction<Id, SignalMessage, SignalMessage> interceptor) {
		InMemorySignalingBus bus = new InMemorySignalingBus(interceptor);
		buses.add(bus);
		return bus;
	}

	private static InetAddress localNonLoopbackIpv4() {
		try {
			var ifaces = java.net.NetworkInterface.getNetworkInterfaces();
			while (ifaces != null && ifaces.hasMoreElements()) {
				var iface = ifaces.nextElement();
				if (!iface.isUp() || iface.isLoopback() || iface.isPointToPoint() || iface.isVirtual()) {
					continue;
				}
				var addrs = iface.getInetAddresses();
				while (addrs.hasMoreElements()) {
					InetAddress addr = addrs.nextElement();
					if (addr instanceof java.net.Inet4Address
							&& !addr.isLoopbackAddress()
							&& !addr.isLinkLocalAddress()
							&& !addr.isMulticastAddress()) {
						return addr;
					}
				}
			}
			return InetAddress.getLoopbackAddress();
		} catch (Exception e) {
			throw new AssertionError(e);
		}
	}

	private static PeerChannelConfig loopbackConfig() {
		return PeerChannelConfig.builder()
				.connectTimeout(Duration.ofSeconds(15))
				.idleTimeout(Duration.ofSeconds(15))
				.keepaliveInterval(Duration.ofSeconds(5))
				.bindAddresses(List.of(localNonLoopbackIpv4()))
				.build();
	}

	@Test
	void connectAndExchangeBidirectionalAndUnidirectionalStreams() throws Exception {
		Id aliceId = Id.random();
		Id bobId = Id.random();
		InMemorySignalingBus bus = newBus();

		CompletableFuture<PeerChannel> bobChannelFuture = new CompletableFuture<>();
		CompletableFuture<byte[]> bobBidiReceived = new CompletableFuture<>();
		CompletableFuture<byte[]> aliceUniReceived = new CompletableFuture<>();

		PeerChannelListener aliceListener = new PeerChannelListener() {
			@Override
			public void onStream(PeerChannel channel, PeerStream stream) {
				readAllStream(stream).whenComplete((bytes, err) -> {
					if (err != null) {
						aliceUniReceived.completeExceptionally(err);
					} else {
						aliceUniReceived.complete(bytes);
					}
				});
			}
		};

		PeerChannelListener bobListener = new PeerChannelListener() {
			@Override
			public void onStateChanged(PeerChannel channel, @NonNull ChannelState state) {
				if (state == ChannelState.CONNECTED) {
					bobChannelFuture.complete(channel);
				}
			}

			@Override
			public void onStream(PeerChannel channel, PeerStream stream) {
				readAllStream(stream).thenCompose(bytes -> {
					bobBidiReceived.complete(bytes);
					byte[] reply = ("echo:" + new String(bytes, StandardCharsets.UTF_8))
							.getBytes(StandardCharsets.UTF_8);
					return stream.write(reply, true);
				});
			}
		};

		try (PeerChannelManager aliceMgr = PeerChannelManager.builder(vertx, aliceId, bus.endpoint(aliceId))
				.config(loopbackConfig())
				.build();
			 PeerChannelManager bobMgr = PeerChannelManager.builder(vertx, bobId, bus.endpoint(bobId))
				.config(loopbackConfig())
				.incomingHandler((from, offer) -> bobListener)
				.build()) {

			PeerChannel aliceCh = aliceMgr.openChannel(bobId, aliceListener).get(15, TimeUnit.SECONDS);
			PeerChannel bobCh = bobChannelFuture.get(15, TimeUnit.SECONDS);

			assertTrue(aliceCh.isConnected());
			assertTrue(bobCh.isConnected());
			assertEquals(PeerChannelConfig.DEFAULT_ALPN, aliceCh.getAlpn());
			assertEquals(PeerChannelConfig.DEFAULT_ALPN, bobCh.getAlpn());
			assertNotNull(aliceCh.getSelectedPair());

			// Bidirectional stream Alice -> Bob -> Alice
			PeerStream bidi = aliceCh.openStream().get(5, TimeUnit.SECONDS);
			assertTrue(bidi.isBidirectional());
			assertTrue(bidi.isLocalInitiated());
			byte[] req = "hello-boson-datachannel".getBytes(StandardCharsets.UTF_8);
			bidi.write(req, true).get(5, TimeUnit.SECONDS);

			assertArrayEquals(req, bobBidiReceived.get(5, TimeUnit.SECONDS));
			byte[] reply = readAllStream(bidi).get(5, TimeUnit.SECONDS);
			assertEquals("echo:hello-boson-datachannel", new String(reply, StandardCharsets.UTF_8));
			assertNull(bidi.read().get(5, TimeUnit.SECONDS));

			// Unidirectional stream Bob -> Alice
			PeerStream uni = bobCh.openUnidirectionalStream().get(5, TimeUnit.SECONDS);
			assertTrue(uni.isWritable());
			byte[] uniPayload = "unidirectional-push-message".getBytes(StandardCharsets.UTF_8);
			uni.write(uniPayload, true).get(5, TimeUnit.SECONDS);
			assertArrayEquals(uniPayload, aliceUniReceived.get(5, TimeUnit.SECONDS));

			aliceCh.close(0L, "done").get(5, TimeUnit.SECONDS);
			bobCh.close(0L, "done").get(5, TimeUnit.SECONDS);
			assertEquals(ChannelState.CLOSED, aliceCh.getState());
			assertEquals(ChannelState.CLOSED, bobCh.getState());
		}
	}

	@Test
	void largeStreamTransferExercisesFlowControlBackpressure() throws Exception {
		Id aliceId = Id.random();
		Id bobId = Id.random();
		InMemorySignalingBus bus = newBus();

		PeerChannelConfig tightWindowConfig = PeerChannelConfig.builder()
				.connectTimeout(Duration.ofSeconds(15))
				.initialMaxData(128 * 1024L)
				.initialMaxStreamData(64 * 1024L)
				.streamReadBufferBytes(32 * 1024)
				.bindAddresses(List.of(localNonLoopbackIpv4()))
				.build();

		CompletableFuture<byte[]> bobReceivedHash = new CompletableFuture<>();

		PeerChannelListener bobListener = new PeerChannelListener() {
			@Override
			public void onStream(PeerChannel channel, PeerStream stream) {
				readAllStream(stream).whenComplete((bytes, err) -> {
					if (err != null) {
						bobReceivedHash.completeExceptionally(err);
					} else {
						bobReceivedHash.complete(sha256(bytes));
					}
				});
			}
		};

		try (PeerChannelManager aliceMgr = PeerChannelManager.builder(vertx, aliceId, bus.endpoint(aliceId))
				.config(tightWindowConfig)
				.build();
			 PeerChannelManager bobMgr = PeerChannelManager.builder(vertx, bobId, bus.endpoint(bobId))
				.config(tightWindowConfig)
				.incomingHandler((from, offer) -> bobListener)
				.build()) {

			PeerChannel aliceCh = aliceMgr.openChannel(bobId, new PeerChannelListener() {}).get(15, TimeUnit.SECONDS);

			// 2 MiB payload (> 32x per-stream flow-control window) sent in 32 KiB chunks.
			int totalBytes = 2 * 1024 * 1024;
			byte[] payload = new byte[totalBytes];
			new Random(123456789L).nextBytes(payload);
			byte[] expectedHash = sha256(payload);

			PeerStream stream = aliceCh.openStream().get(5, TimeUnit.SECONDS);
			int chunkSize = 32 * 1024;
			for (int off = 0; off < totalBytes; off += chunkSize) {
				int len = Math.min(chunkSize, totalBytes - off);
				byte[] chunk = new byte[len];
				System.arraycopy(payload, off, chunk, 0, len);
				boolean fin = (off + len == totalBytes);
				stream.write(chunk, fin).get(15, TimeUnit.SECONDS);
			}

			byte[] actualHash = bobReceivedHash.get(20, TimeUnit.SECONDS);
			assertArrayEquals(expectedHash, actualHash);

			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void exchangeDatagramsAndRejectOversized() throws Exception {
		Id aliceId = Id.random();
		Id bobId = Id.random();
		InMemorySignalingBus bus = newBus();

		CompletableFuture<byte[]> bobGotDgram = new CompletableFuture<>();
		CompletableFuture<byte[]> aliceGotDgram = new CompletableFuture<>();

		PeerChannelListener aliceListener = new PeerChannelListener() {
			@Override
			public void onDatagram(PeerChannel channel, byte[] datagram) {
				aliceGotDgram.complete(datagram);
			}
		};

		PeerChannelListener bobListener = new PeerChannelListener() {
			@Override
			public void onDatagram(PeerChannel channel, byte[] datagram) {
				bobGotDgram.complete(datagram);
				channel.sendDatagram("pong-dgram".getBytes(StandardCharsets.UTF_8));
			}
		};

		try (PeerChannelManager aliceMgr = PeerChannelManager.builder(vertx, aliceId, bus.endpoint(aliceId))
				.config(loopbackConfig())
				.build();
			 PeerChannelManager bobMgr = PeerChannelManager.builder(vertx, bobId, bus.endpoint(bobId))
				.config(loopbackConfig())
				.incomingHandler((from, offer) -> bobListener)
				.build()) {

			PeerChannel aliceCh = aliceMgr.openChannel(bobId, aliceListener).get(15, TimeUnit.SECONDS);
			long maxDgram = aliceCh.getMaxDatagramSize();
			assertTrue(maxDgram > 100, "Expected positive max datagram size, got " + maxDgram);

			byte[] ping = "ping-dgram".getBytes(StandardCharsets.UTF_8);
			aliceCh.sendDatagram(ping).get(5, TimeUnit.SECONDS);
			assertArrayEquals(ping, bobGotDgram.get(5, TimeUnit.SECONDS));
			assertEquals("pong-dgram", new String(aliceGotDgram.get(5, TimeUnit.SECONDS), StandardCharsets.UTF_8));

			byte[] oversized = new byte[(int) maxDgram + 100];
			CompletionException ex = assertThrows(CompletionException.class,
					() -> aliceCh.sendDatagram(oversized).join());
			assertTrue(ex.getCause() instanceof ChannelException);
			assertEquals(ChannelException.ErrorCode.DATAGRAM_TOO_LARGE,
					((ChannelException) ex.getCause()).getCode());

			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void identityBindingAuthenticationPassesAndRejectsMismatch() throws Exception {
		Signature.KeyPair aliceKey = Signature.KeyPair.random();
		Signature.KeyPair bobKey = Signature.KeyPair.random();
		Signature.KeyPair impostorKey = Signature.KeyPair.random();
		Id aliceId = Id.of(aliceKey.publicKey().bytes());
		Id bobId = Id.of(bobKey.publicKey().bytes());

		PeerChannelConfig strictConfig = PeerChannelConfig.builder()
				.connectTimeout(Duration.ofSeconds(10))
				.requireIdentityBinding(true)
				.bindAddresses(List.of(localNonLoopbackIpv4()))
				.build();

		// Positive case: both sides sign ephemeral TLS certs with their Ed25519 identity keys.
		InMemorySignalingBus busOk = newBus();
		try (PeerChannelManager aliceMgr = PeerChannelManager.builder(vertx, aliceId, busOk.endpoint(aliceId))
				.identityPrivateKey(aliceKey.privateKey())
				.config(strictConfig)
				.build();
			 PeerChannelManager bobMgr = PeerChannelManager.builder(vertx, bobId, busOk.endpoint(bobId))
				.identityPrivateKey(bobKey.privateKey())
				.config(strictConfig)
				.incomingHandler((from, offer) -> new PeerChannelListener() {})
				.build()) {

			PeerChannel ch = aliceMgr.openChannel(bobId, new PeerChannelListener() {}).get(15, TimeUnit.SECONDS);
			assertTrue(ch.isConnected());
			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}

		// Negative case: Bob presents a certificate bound to impostorKey instead of bobId.
		InMemorySignalingBus busBad = newBus();
		try (PeerChannelManager aliceMgr = PeerChannelManager.builder(vertx, aliceId, busBad.endpoint(aliceId))
				.identityPrivateKey(aliceKey.privateKey())
				.config(strictConfig)
				.build();
			 PeerChannelManager bobMgr = PeerChannelManager.builder(vertx, bobId, busBad.endpoint(bobId))
				.identityPrivateKey(impostorKey.privateKey())
				.config(strictConfig)
				.incomingHandler((from, offer) -> new PeerChannelListener() {})
				.build()) {

			CompletionException ex = assertThrows(CompletionException.class,
					() -> aliceMgr.openChannel(bobId, new PeerChannelListener() {}).join());
			assertTrue(ex.getCause() instanceof ChannelException);
			assertEquals(ChannelException.ErrorCode.AUTH_FAILED,
					((ChannelException) ex.getCause()).getCode());
			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void fingerprintMismatchRejectedByQuicTls() throws Exception {
		Id aliceId = Id.random();
		Id bobId = Id.random();

		// Tamper with ANSWER's certificate fingerprint in flight to simulate MITM / wrong cert.
		InMemorySignalingBus bus = newBus((from, msg) -> {
			if (msg.getType() == SignalType.ANSWER && msg.getCertFingerprint() != null) {
				byte[] tampered = msg.getCertFingerprint();
				tampered[0] ^= 0x5A;
				return SignalMessage.builder(SignalType.ANSWER, msg.getSessionId())
						.iceCredentials(msg.getIceUfrag(), msg.getIcePassword())
						.certFingerprint(tampered)
						.candidates(msg.getCandidates())
						.endOfCandidates(msg.isEndOfCandidates())
						.alpn(msg.getAlpn())
						.build();
			}
			return msg;
		});

		try (PeerChannelManager aliceMgr = PeerChannelManager.builder(vertx, aliceId, bus.endpoint(aliceId))
				.config(loopbackConfig())
				.build();
			 PeerChannelManager bobMgr = PeerChannelManager.builder(vertx, bobId, bus.endpoint(bobId))
				.config(loopbackConfig())
				.incomingHandler((from, offer) -> new PeerChannelListener() {})
				.build()) {

			CompletionException ex = assertThrows(CompletionException.class,
					() -> aliceMgr.openChannel(bobId, new PeerChannelListener() {}).join());
			assertTrue(ex.getCause() instanceof ChannelException);
			assertEquals(ChannelException.ErrorCode.AUTH_FAILED,
					((ChannelException) ex.getCause()).getCode());

			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void simultaneousOpenGlareResolvesToSingleConnectedChannel() throws Exception {
		Id aliceId = Id.random();
		Id bobId = Id.random();

		// Hold both initial OFFERs briefly until both sides have sent them, guaranteeing true glare.
		CountDownLatch bothOffersSent = new CountDownLatch(2);
		AtomicInteger offerCount = new AtomicInteger();
		InMemorySignalingBus bus = newBus();
		bus.setInterceptor((from, msg) -> {
			if (msg.getType() == SignalType.OFFER && offerCount.incrementAndGet() <= 2) {
				bothOffersSent.countDown();
				try {
					bothOffersSent.await(5, TimeUnit.SECONDS);
				} catch (InterruptedException ignored) {
					Thread.currentThread().interrupt();
				}
			}
			return msg;
		});

		CompletableFuture<byte[]> bobGotStream = new CompletableFuture<>();

		try (PeerChannelManager aliceMgr = PeerChannelManager.builder(vertx, aliceId, bus.endpoint(aliceId))
				.config(loopbackConfig())
				.build();
			 PeerChannelManager bobMgr = PeerChannelManager.builder(vertx, bobId, bus.endpoint(bobId))
				.config(loopbackConfig())
				.build()) {

			CompletableFuture<PeerChannel> aliceFut = aliceMgr.openChannel(bobId, new PeerChannelListener() {});
			CompletableFuture<PeerChannel> bobFut = bobMgr.openChannel(aliceId, new PeerChannelListener() {
				@Override
				public void onStream(PeerChannel channel, PeerStream stream) {
					readAllStream(stream).thenAccept(bobGotStream::complete);
				}
			});

			PeerChannel aliceCh = aliceFut.get(15, TimeUnit.SECONDS);
			PeerChannel bobCh = bobFut.get(15, TimeUnit.SECONDS);

			assertTrue(aliceCh.isConnected());
			assertTrue(bobCh.isConnected());
			assertArrayEquals(aliceCh.getSessionId(), bobCh.getSessionId(),
					"Both peers must converge on the same winning session ID after glare");
			assertTrue(aliceCh.isOfferer() != bobCh.isOfferer(),
					"Exactly one peer must remain offerer and the other switch to answerer");

			// Verify end-to-end data flows on the converged channel.
			PeerStream s = aliceCh.openStream().get(5, TimeUnit.SECONDS);
			byte[] msg = "glare-converged".getBytes(StandardCharsets.UTF_8);
			s.write(msg, true).get(5, TimeUnit.SECONDS);
			assertArrayEquals(msg, bobGotStream.get(5, TimeUnit.SECONDS));

			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void relayOnlyTurnUdpPathAndGracefulDeleteOnClose() throws Exception {
		Id aliceId = Id.random();
		Id bobId = Id.random();
		InMemorySignalingBus bus = newBus();

		InetAddress localIp = localNonLoopbackIpv4();
		try (LocalTurnUdpServer turn = LocalTurnUdpServer.start(vertx, localIp, "boson-realm", "turnuser", "turnpass")) {
			IceServer turnServer = IceServer.turn(localIp.getHostAddress(), turn.getPort(),
					TransportType.UDP, "turnuser", "turnpass");

			// Alice is relay-only (no host candidates); Bob has a loopback host candidate.
			PeerChannelConfig aliceRelayOnly = PeerChannelConfig.builder()
					.connectTimeout(Duration.ofSeconds(15))
					.enableHostCandidates(false)
					.build();
			PeerChannelConfig bobHostOnly = loopbackConfig();

			CompletableFuture<byte[]> bobGotPayload = new CompletableFuture<>();
			try (PeerChannelManager aliceMgr = PeerChannelManager.builder(vertx, aliceId, bus.endpoint(aliceId))
					.iceServerProvider(IceServerProvider.of(List.of(turnServer)))
					.config(aliceRelayOnly)
					.build();
				 PeerChannelManager bobMgr = PeerChannelManager.builder(vertx, bobId, bus.endpoint(bobId))
					.config(bobHostOnly)
					.incomingHandler((from, offer) -> new PeerChannelListener() {
						@Override
						public void onStream(PeerChannel channel, PeerStream stream) {
							readAllStream(stream).thenAccept(bobGotPayload::complete);
						}
					})
					.build()) {

				PeerChannel aliceCh = aliceMgr.openChannel(bobId, new PeerChannelListener() {})
						.get(15, TimeUnit.SECONDS);
				SelectedPair pair = aliceCh.getSelectedPair();
				assertNotNull(pair);
				assertEquals(CandidateType.RELAYED, pair.local().type(),
						"Relay-only offerer must connect via RELAYED TURN candidate");

				byte[] payload = "quic-over-turn-udp-relay".getBytes(StandardCharsets.UTF_8);
				PeerStream stream = aliceCh.openStream().get(5, TimeUnit.SECONDS);
				stream.write(payload, true).get(5, TimeUnit.SECONDS);
				assertArrayEquals(payload, bobGotPayload.get(10, TimeUnit.SECONDS));

				// Closing Alice must send TURN Refresh(Lifetime=0) DELETE.
				aliceCh.close(0L, "done").get(5, TimeUnit.SECONDS);
				assertTrue(turn.awaitDelete(5, TimeUnit.SECONDS),
						"Closing channel must send TURN Lifetime=0 DELETE");

				bobMgr.closeAll().get(5, TimeUnit.SECONDS);
			}
		}
	}

	@Test
	void reentrantWriteCallbacksStreamEvictionAndQueuedFinRejection() throws Exception {
		Id aliceId = Id.random();
		Id bobId = Id.random();
		InMemorySignalingBus bus = newBus();

		PeerChannelConfig tightConfig = PeerChannelConfig.builder()
				.connectTimeout(Duration.ofSeconds(15))
				.initialMaxData(64 * 1024L)
				.initialMaxStreamData(16 * 1024L)
				.streamReadBufferBytes(16 * 1024)
				.bindAddresses(List.of(localNonLoopbackIpv4()))
				.build();

		CompletableFuture<PeerChannel> bobChannelFuture = new CompletableFuture<>();
		AtomicInteger bobStreamsCompleted = new AtomicInteger();

		PeerChannelListener bobListener = new PeerChannelListener() {
			@Override
			public void onStateChanged(PeerChannel channel, @NonNull ChannelState state) {
				if (state == ChannelState.CONNECTED) {
					bobChannelFuture.complete(channel);
				}
			}

			@Override
			public void onStream(PeerChannel channel, PeerStream stream) {
				readAllStream(stream).thenRun(bobStreamsCompleted::incrementAndGet);
			}
		};

		try (PeerChannelManager aliceMgr = PeerChannelManager.builder(vertx, aliceId, bus.endpoint(aliceId))
				.config(tightConfig)
				.build();
			 PeerChannelManager bobMgr = PeerChannelManager.builder(vertx, bobId, bus.endpoint(bobId))
				.config(tightConfig)
				.incomingHandler((from, offer) -> bobListener)
				.build()) {

			PeerChannel aliceCh = aliceMgr.openChannel(bobId, new PeerChannelListener() {}).get(15, TimeUnit.SECONDS);
			PeerChannel bobCh = bobChannelFuture.get(15, TimeUnit.SECONDS);

			// 1. Write exceeding stream window with fin=true queues pendingWrite; subsequent write MUST be rejected immediately.
			PeerStream s1 = aliceCh.openUnidirectionalStream().get(5, TimeUnit.SECONDS);
			byte[] big = new byte[48 * 1024];
			CompletableFuture<Void> w1 = s1.write(big, true);
			CompletionException afterFinEx = assertThrows(CompletionException.class,
					() -> s1.write(new byte[]{1}, false).join());
			assertTrue(afterFinEx.getCause() instanceof ChannelException);
			assertEquals(ChannelException.ErrorCode.CLOSED, ((ChannelException) afterFinEx.getCause()).getCode());

			// 2. Re-entrant openStream() inside w1 completion callback (runs inline inside flushAllPendingWrites!)
			//    must NOT throw ConcurrentModificationException.
			CompletableFuture<PeerStream> reentrantStreamFut = w1.thenCompose(v -> aliceCh.openUnidirectionalStream());
			PeerStream s2 = reentrantStreamFut.get(10, TimeUnit.SECONDS);

			// 3. Re-entrant close() inside s2 write completion callback must also succeed cleanly.
			CompletableFuture<Void> reentrantClose = s2.write(new byte[32 * 1024], true)
					.thenCompose(v -> {
						assertEquals(0, aliceCh.trackedStreamCount().join(),
								"Completed unidirectional streams must be evicted from streams map");
						return aliceCh.close(0L, "reentrant-close");
					});
			reentrantClose.get(10, TimeUnit.SECONDS);
			assertEquals(ChannelState.CLOSED, aliceCh.getState());
			bobCh.close(0L, "done").get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void streamResetPropagatesErrorCode() throws Exception {
		Id aliceId = Id.random();
		Id bobId = Id.random();
		InMemorySignalingBus bus = newBus();

		CompletableFuture<Throwable> bobReadErr = new CompletableFuture<>();
		PeerChannelListener bobListener = new PeerChannelListener() {
			@Override
			public void onStream(PeerChannel channel, PeerStream stream) {
				stream.read().whenComplete((bytes, err) -> {
					if (err != null) {
						bobReadErr.complete(err);
					} else {
						stream.read().whenComplete((b2, e2) -> bobReadErr.complete(e2));
					}
				});
			}
		};

		try (PeerChannelManager aliceMgr = PeerChannelManager.builder(vertx, aliceId, bus.endpoint(aliceId))
				.config(loopbackConfig())
				.build();
			 PeerChannelManager bobMgr = PeerChannelManager.builder(vertx, bobId, bus.endpoint(bobId))
				.config(loopbackConfig())
				.incomingHandler((from, offer) -> bobListener)
				.build()) {

			PeerChannel aliceCh = aliceMgr.openChannel(bobId, new PeerChannelListener() {}).get(15, TimeUnit.SECONDS);
			PeerStream stream = aliceCh.openStream().get(5, TimeUnit.SECONDS);
			stream.write("hello".getBytes(StandardCharsets.UTF_8), false).get(5, TimeUnit.SECONDS);
			stream.reset(0x42L).get(5, TimeUnit.SECONDS);

			Throwable remoteErr = bobReadErr.get(10, TimeUnit.SECONDS);
			assertNotNull(remoteErr);
			Throwable cause = remoteErr instanceof CompletionException ? remoteErr.getCause() : remoteErr;
			assertTrue(cause instanceof ChannelException, "Expected ChannelException, got " + cause);
			ChannelException ce = (ChannelException) cause;
			assertEquals(ChannelException.ErrorCode.STREAM_RESET, ce.getCode());
			assertEquals(0x42L, ce.getApplicationErrorCode());

			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void alpnMismatchRejectedInsteadOfOverwritingLocalAlpn() throws Exception {
		Id aliceId = Id.random();
		Id bobId = Id.random();
		InMemorySignalingBus bus = newBus();

		PeerChannelConfig aliceCfg = PeerChannelConfig.builder()
				.connectTimeout(Duration.ofSeconds(10))
				.alpn("boson-rpc/1")
				.bindAddresses(List.of(localNonLoopbackIpv4()))
				.build();
		PeerChannelConfig bobCfg = PeerChannelConfig.builder()
				.connectTimeout(Duration.ofSeconds(10))
				.alpn("boson-media/1")
				.bindAddresses(List.of(localNonLoopbackIpv4()))
				.build();

		CompletableFuture<Throwable> bobCloseCause = new CompletableFuture<>();
		try (PeerChannelManager aliceMgr = PeerChannelManager.builder(vertx, aliceId, bus.endpoint(aliceId))
				.config(aliceCfg)
				.build();
			 PeerChannelManager bobMgr = PeerChannelManager.builder(vertx, bobId, bus.endpoint(bobId))
				.config(bobCfg)
				.incomingHandler((from, offer) -> new PeerChannelListener() {
					@Override
					public void onClosed(PeerChannel channel, Throwable cause) {
						bobCloseCause.complete(cause);
					}
				})
				.build()) {

			CompletionException ex = assertThrows(CompletionException.class,
					() -> aliceMgr.openChannel(bobId, new PeerChannelListener() {}).join());
			assertTrue(ex.getCause() instanceof ChannelException);
			Throwable bobErr = bobCloseCause.get(10, TimeUnit.SECONDS);
			assertTrue(bobErr instanceof ChannelException);
			assertEquals(ChannelException.ErrorCode.SIGNALING_ERROR, ((ChannelException) bobErr).getCode());

			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void nonZeroPeerAppCloseCodePreservedInOnClosedCause() throws Exception {
		Id aliceId = Id.random();
		Id bobId = Id.random();
		InMemorySignalingBus bus = newBus();

		CompletableFuture<Throwable> bobClosedCause = new CompletableFuture<>();
		try (PeerChannelManager aliceMgr = PeerChannelManager.builder(vertx, aliceId, bus.endpoint(aliceId))
				.config(loopbackConfig())
				.build();
			 PeerChannelManager bobMgr = PeerChannelManager.builder(vertx, bobId, bus.endpoint(bobId))
				.config(loopbackConfig())
				.incomingHandler((from, offer) -> new PeerChannelListener() {
					@Override
					public void onClosed(PeerChannel channel, Throwable cause) {
						bobClosedCause.complete(cause);
					}
				})
				.build()) {

			PeerChannel aliceCh = aliceMgr.openChannel(bobId, new PeerChannelListener() {}).get(15, TimeUnit.SECONDS);
			aliceCh.close(0x2005L, "policy violation").get(5, TimeUnit.SECONDS);

			Throwable err = bobClosedCause.get(10, TimeUnit.SECONDS);
			assertTrue(err instanceof ChannelException, "Non-zero peer close must pass ChannelException cause");
			ChannelException ce = (ChannelException) err;
			assertEquals(ChannelException.ErrorCode.CLOSED, ce.getCode());
			assertEquals(0x2005L, ce.getApplicationErrorCode());

			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void incomingRejectionConnectTimeoutAndNonTrickleIce() throws Exception {
		Id aliceId = Id.random();
		Id bobId = Id.random();

		// 1. Incoming offer rejected (incomingHandler returns null -> remote receives signaling CLOSE).
		InMemorySignalingBus rejectBus = newBus();
		try (PeerChannelManager aliceMgr = PeerChannelManager.builder(vertx, aliceId, rejectBus.endpoint(aliceId))
				.config(loopbackConfig())
				.build();
			 PeerChannelManager bobMgr = PeerChannelManager.builder(vertx, bobId, rejectBus.endpoint(bobId))
				.config(loopbackConfig())
				.incomingHandler((from, offer) -> null)
				.build()) {
			CompletionException ex = assertThrows(CompletionException.class,
					() -> aliceMgr.openChannel(bobId, new PeerChannelListener() {}).join());
			assertTrue(ex.getCause() instanceof ChannelException);
			assertEquals(ChannelException.ErrorCode.CLOSED, ((ChannelException) ex.getCause()).getCode());
			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}

		// 2. Connect timeout when peer never answers.
		InMemorySignalingBus silentBus = newBus((from, msg) -> null);
		PeerChannelConfig shortTimeout = PeerChannelConfig.builder()
				.connectTimeout(Duration.ofMillis(400))
				.bindAddresses(List.of(localNonLoopbackIpv4()))
				.build();
		try (PeerChannelManager aliceMgr = PeerChannelManager.builder(vertx, aliceId, silentBus.endpoint(aliceId))
				.config(shortTimeout)
				.build()) {
			CompletionException ex = assertThrows(CompletionException.class,
					() -> aliceMgr.openChannel(bobId, new PeerChannelListener() {}).join());
			assertTrue(ex.getCause() instanceof ChannelException);
			assertEquals(ChannelException.ErrorCode.TIMEOUT, ((ChannelException) ex.getCause()).getCode());
			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
		}

		// 3. Non-trickle ICE (trickleIce = false) connects and exchanges data cleanly.
		InMemorySignalingBus nonTrickleBus = newBus();
		PeerChannelConfig nonTrickleCfg = PeerChannelConfig.builder()
				.connectTimeout(Duration.ofSeconds(15))
				.trickleIce(false)
				.bindAddresses(List.of(localNonLoopbackIpv4()))
				.build();
		CompletableFuture<byte[]> bobGot = new CompletableFuture<>();
		try (PeerChannelManager aliceMgr = PeerChannelManager.builder(vertx, aliceId, nonTrickleBus.endpoint(aliceId))
				.config(nonTrickleCfg)
				.build();
			 PeerChannelManager bobMgr = PeerChannelManager.builder(vertx, bobId, nonTrickleBus.endpoint(bobId))
				.config(nonTrickleCfg)
				.incomingHandler((from, offer) -> new PeerChannelListener() {
					@Override
					public void onStream(PeerChannel channel, PeerStream stream) {
						readAllStream(stream).thenAccept(bobGot::complete);
					}
				})
				.build()) {
			PeerChannel aliceCh = aliceMgr.openChannel(bobId, new PeerChannelListener() {}).get(15, TimeUnit.SECONDS);
			PeerStream s = aliceCh.openUnidirectionalStream().get(5, TimeUnit.SECONDS);
			byte[] payload = "non-trickle-ok".getBytes(StandardCharsets.UTF_8);
			s.write(payload, true).get(5, TimeUnit.SECONDS);
			assertArrayEquals(payload, bobGot.get(10, TimeUnit.SECONDS));
			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void preWriteReadCanceledReadAndStreamCreditReservation() throws Exception {
		Id aliceId = Id.random();
		Id bobId = Id.random();
		InMemorySignalingBus bus = newBus();

		// Bob allows only 1 concurrent peer-initiated bidirectional stream so we can verify credit reservation.
		PeerChannelConfig bobCfg = PeerChannelConfig.builder()
				.connectTimeout(Duration.ofSeconds(15))
				.maxBidiStreams(1L)
				.bindAddresses(List.of(localNonLoopbackIpv4()))
				.build();

		CompletableFuture<PeerStream> bobStream1 = new CompletableFuture<>();
		try (PeerChannelManager aliceMgr = PeerChannelManager.builder(vertx, aliceId, bus.endpoint(aliceId))
				.config(loopbackConfig())
				.build();
			 PeerChannelManager bobMgr = PeerChannelManager.builder(vertx, bobId, bus.endpoint(bobId))
				.config(bobCfg)
				.incomingHandler((from, offer) -> new PeerChannelListener() {
					@Override
					public void onStream(PeerChannel channel, PeerStream stream) {
						bobStream1.complete(stream);
					}
				})
				.build()) {

			PeerChannel aliceCh = aliceMgr.openChannel(bobId, new PeerChannelListener() {}).get(15, TimeUnit.SECONDS);

			// 1. Reserve stream credit immediately on openStream() before any write occurs.
			PeerStream s1 = aliceCh.openStream().get(5, TimeUnit.SECONDS);
			CompletionException limitEx = assertThrows(CompletionException.class,
					() -> aliceCh.openStream().join());
			assertTrue(limitEx.getCause() instanceof ChannelException);
			assertEquals(ChannelException.ErrorCode.QUIC_ERROR,
					((ChannelException) limitEx.getCause()).getCode());

			// 2. Queue read() on s1 BEFORE its first write; must stay pending instead of returning false EOF.
			CompletableFuture<byte[]> preWriteRead = s1.read();
			assertFalse(preWriteRead.isDone(), "Pre-write read() must remain pending until peer replies");

			byte[] req = "hello-pre-write".getBytes(StandardCharsets.UTF_8);
			s1.write(req, false).get(5, TimeUnit.SECONDS);

			PeerStream bobS1 = bobStream1.get(10, TimeUnit.SECONDS);
			byte[] gotReq = bobS1.read().get(5, TimeUnit.SECONDS);
			assertArrayEquals(req, gotReq);

			byte[] reply1 = "reply-after-pre-write".getBytes(StandardCharsets.UTF_8);
			bobS1.write(reply1, false).get(5, TimeUnit.SECONDS);
			assertArrayEquals(reply1, preWriteRead.get(5, TimeUnit.SECONDS),
					"Pre-write read() must receive peer reply rather than null EOF");

			// 3. Cancel a pending read() before peer sends data; next read() must still receive the payload.
			CompletableFuture<byte[]> canceledRead = s1.read();
			assertTrue(canceledRead.cancel(true));

			byte[] reply2 = "preserved-after-cancel".getBytes(StandardCharsets.UTF_8);
			bobS1.write(reply2, true).get(5, TimeUnit.SECONDS);

			byte[] gotReply2 = readAllStream(s1).get(5, TimeUnit.SECONDS);
			assertArrayEquals(reply2, gotReply2,
					"Canceled read() future must not discard incoming QUIC stream data");

			s1.finish().get(5, TimeUnit.SECONDS);
			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void serializesConcurrentOpensRetiresClosedOffersAndRejectsStaleOffers() throws Exception {
		Id aliceId = Id.random();
		Id bobId = Id.random();

		List<SignalMessage> aliceToBobSignals = new CopyOnWriteArrayList<>();
		InMemorySignalingBus bus = newBus((from, msg) -> {
			if (from.equals(aliceId)) {
				aliceToBobSignals.add(msg);
			}
			return msg;
		});

		AtomicInteger bobAcceptedCount = new AtomicInteger();
		try (PeerChannelManager aliceMgr = PeerChannelManager.builder(vertx, aliceId, bus.endpoint(aliceId))
				.config(loopbackConfig())
				.build();
			 PeerChannelManager bobMgr = PeerChannelManager.builder(vertx, bobId, bus.endpoint(bobId))
				.config(PeerChannelConfig.builder()
						.connectTimeout(Duration.ofSeconds(15))
						.maxOfferAge(Duration.ofSeconds(60))
						.bindAddresses(List.of(localNonLoopbackIpv4()))
						.build())
				.incomingHandler((from, offer) -> {
					bobAcceptedCount.incrementAndGet();
					return new PeerChannelListener() {};
				})
				.build()) {

			// 1. Two simultaneous openChannel() calls to the same peer serialize cleanly and both connect.
			CompletableFuture<PeerChannel> open1 = aliceMgr.openChannel(bobId, new PeerChannelListener() {});
			CompletableFuture<PeerChannel> open2 = aliceMgr.openChannel(bobId, new PeerChannelListener() {});
			PeerChannel ch1 = open1.get(20, TimeUnit.SECONDS);
			PeerChannel ch2 = open2.get(20, TimeUnit.SECONDS);
			assertEquals(ChannelState.CONNECTED, ch1.getState());
			assertEquals(ChannelState.CONNECTED, ch2.getState());
			assertEquals(2, bobAcceptedCount.get());

			// 2. Closing an established channel sends a signaling CLOSE tombstone to retire the DHT OFFER.
			ch1.close(0L, "done").get(5, TimeUnit.SECONDS);
			ch2.close(0L, "done").get(5, TimeUnit.SECONDS);

			long deadline = System.currentTimeMillis() + 3000L;
			boolean sawCloseTombstone = false;
			while (System.currentTimeMillis() < deadline) {
				sawCloseTombstone = aliceToBobSignals.stream().anyMatch(m -> m.getType() == SignalType.CLOSE);
				if (sawCloseTombstone) {
					break;
				}
				Thread.sleep(20);
			}
			assertTrue(sawCloseTombstone, "Closing a connected channel must emit a signaling CLOSE tombstone");

			// 3. Stale incoming OFFER (older than maxOfferAge) must be dropped without invoking incomingHandler.
			int beforeStale = bobAcceptedCount.get();
			byte[] staleSession = new byte[SignalMessage.SESSION_ID_BYTES];
			Arrays.fill(staleSession, (byte) 0x5A);
			byte[] dummyFp = new byte[SignalMessage.FINGERPRINT_BYTES];
			Arrays.fill(dummyFp, (byte) 0x3C);
			SignalMessage staleOffer = SignalMessage.builder(SignalType.OFFER, staleSession)
					.iceCredentials("staleUfrag", "stalePassword12345678901")
					.certFingerprint(dummyFp)
					.tieBreaker(999L)
					.createdAt((System.currentTimeMillis() / 1000L) - 3600L)
					.build();
			bus.endpoint(aliceId).send(bobId, staleOffer).get(5, TimeUnit.SECONDS);
			Thread.sleep(150);
			assertEquals(beforeStale, bobAcceptedCount.get(),
					"Stale OFFER older than maxOfferAge must be ignored");

			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void atomicIncomingOfferAdmissionDeduplicatesConcurrentDeliveries() throws Exception {
		Id aliceId = Id.random();
		Id bobId = Id.random();

		List<BiConsumer<Id, SignalMessage>> bobListeners = new CopyOnWriteArrayList<>();
		SignalingChannel manualSignaling = new SignalingChannel() {
			@Override
			public CompletableFuture<Void> send(Id remotePeerId, SignalMessage message) {
				return CompletableFuture.completedFuture(null);
			}

			@Override
			public AutoCloseable onMessage(BiConsumer<Id, SignalMessage> listener) {
				bobListeners.add(listener);
				return () -> bobListeners.remove(listener);
			}
		};

		AtomicInteger handlerCalls = new AtomicInteger();
		CountDownLatch enteredHandler = new CountDownLatch(1);
		CountDownLatch releaseHandler = new CountDownLatch(1);

		try (PeerChannelManager bobMgr = PeerChannelManager.builder(vertx, bobId, manualSignaling)
				.config(loopbackConfig())
				.incomingHandler((from, offer) -> {
					handlerCalls.incrementAndGet();
					enteredHandler.countDown();
					try {
						releaseHandler.await(5, TimeUnit.SECONDS);
					} catch (InterruptedException e) {
						Thread.currentThread().interrupt();
					}
					return new PeerChannelListener() {};
				})
				.build()) {

			byte[] sessionId = new byte[SignalMessage.SESSION_ID_BYTES];
			Arrays.fill(sessionId, (byte) 0x77);
			byte[] fp = new byte[SignalMessage.FINGERPRINT_BYTES];
			Arrays.fill(fp, (byte) 0x22);
			SignalMessage offer = SignalMessage.builder(SignalType.OFFER, sessionId)
					.iceCredentials("dupUfrag", "dupPassword1234567890123")
					.certFingerprint(fp)
					.tieBreaker(555L)
					.createdAt(System.currentTimeMillis() / 1000L)
					.build();

			BiConsumer<Id, SignalMessage> bobSink = bobListeners.get(0);
			CompletableFuture<Void> t1 = CompletableFuture.runAsync(() -> bobSink.accept(aliceId, offer));
			assertTrue(enteredHandler.await(5, TimeUnit.SECONDS));

			// Second concurrent delivery of the exact same OFFER while t1 is still inside incomingHandler.
			CompletableFuture<Void> t2 = CompletableFuture.runAsync(() -> bobSink.accept(aliceId, offer));
			t2.get(5, TimeUnit.SECONDS);

			releaseHandler.countDown();
			t1.get(5, TimeUnit.SECONDS);

			assertEquals(1, handlerCalls.get(),
					"Concurrent duplicate OFFERs for the same session must invoke incomingHandler only once");
			assertEquals(1, bobMgr.getActiveChannels().size(),
					"Exactly one PeerChannel must be admitted for duplicate OFFER deliveries");

			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void canceledBufferedReadPreservesPayload() throws Exception {
		Id aliceId = Id.random();
		Id bobId = Id.random();
		InMemorySignalingBus bus = newBus();

		CompletableFuture<PeerChannel> bobChFut = new CompletableFuture<>();
		CompletableFuture<PeerStream> bobStream = new CompletableFuture<>();
		try (PeerChannelManager aliceMgr = PeerChannelManager.builder(vertx, aliceId, bus.endpoint(aliceId))
				.config(loopbackConfig())
				.build();
			 PeerChannelManager bobMgr = PeerChannelManager.builder(vertx, bobId, bus.endpoint(bobId))
				.config(loopbackConfig())
				.incomingHandler((from, offer) -> new PeerChannelListener() {
					@Override
					public void onStream(PeerChannel channel, PeerStream stream) {
						bobChFut.complete(channel);
						bobStream.complete(stream);
					}
				})
				.build()) {

			PeerChannel aliceCh = aliceMgr.openChannel(bobId, new PeerChannelListener() {}).get(15, TimeUnit.SECONDS);
			PeerStream s = aliceCh.openUnidirectionalStream().get(5, TimeUnit.SECONDS);
			byte[] payload = "buffered-chunk-must-survive-cancel".getBytes(StandardCharsets.UTF_8);
			s.write(payload, true).get(5, TimeUnit.SECONDS);

			PeerChannel bobCh = bobChFut.get(10, TimeUnit.SECONDS);
			PeerStream rx = bobStream.get(10, TimeUnit.SECONDS);
			// Wait briefly so payload + FIN are already drained into PeerStream.bufferedReads.
			Thread.sleep(150);

			// Submit an already-canceled read future directly into enqueueStreamRead (reproducing a
			// cancel occurring while the context task is queued); the buffered payload must survive.
			CompletableFuture<byte[]> canceled = new CompletableFuture<>();
			assertTrue(canceled.cancel(true));
			bobCh.enqueueStreamRead(rx, canceled);

			byte[] got = readAllStream(rx).get(5, TimeUnit.SECONDS);
			assertArrayEquals(payload, got,
					"Canceling a buffered read() while queued must not discard buffered payload");

			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void settlesCurrentOpenWhenNextQueuedOpenThrowsSynchronously() throws Exception {
		Signature.KeyPair aliceKey = Signature.KeyPair.random();
		Id aliceId = Id.of(aliceKey.publicKey().bytes());
		Id bobId = Id.random();
		InMemorySignalingBus bus = newBus();

		try (PeerChannelManager aliceMgr = PeerChannelManager.builder(vertx, aliceId, bus.endpoint(aliceId))
				.identityPrivateKey(aliceKey.privateKey())
				.config(loopbackConfig())
				.build();
			 PeerChannelManager bobMgr = PeerChannelManager.builder(vertx, bobId, bus.endpoint(bobId))
				.config(loopbackConfig())
				.incomingHandler((from, offer) -> {
					// Destroy Alice's identity key before open1 finishes so open2 throws synchronously
					// inside ChannelCertificate.generate() when the queue advances.
					aliceKey.privateKey().destroy();
					return new PeerChannelListener() {};
				})
				.build()) {

			CompletableFuture<PeerChannel> open1 = aliceMgr.openChannel(bobId, new PeerChannelListener() {});
			CompletableFuture<PeerChannel> open2 = aliceMgr.openChannel(bobId, new PeerChannelListener() {});

			// open1 MUST settle cleanly even though open2 throws synchronously during startup.
			PeerChannel ch1 = open1.get(15, TimeUnit.SECONDS);
			assertEquals(ChannelState.CONNECTED, ch1.getState());

			// open2 MUST fail cleanly (never hang) and be dequeued.
			assertThrows(CompletionException.class, () -> open2.join());

			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void serializesInboundAndOutboundNegotiationsForSamePeer() throws Exception {
		Id aliceId = Id.random();
		Id bobId = Id.random();
		List<SignalMessage> bobToAliceSignals = new CopyOnWriteArrayList<>();
		InMemorySignalingBus bus = newBus((from, msg) -> {
			if (from.equals(bobId)) {
				bobToAliceSignals.add(msg);
			}
			return msg;
		});

		AtomicReference<PeerChannelManager> bobMgrRef = new AtomicReference<>();
		CompletableFuture<PeerChannel> bobOutboundFuture = new CompletableFuture<>();
		AtomicInteger aliceIncomingCount = new AtomicInteger();

		try (PeerChannelManager aliceMgr = PeerChannelManager.builder(vertx, aliceId, bus.endpoint(aliceId))
				.config(loopbackConfig())
				.incomingHandler((from, offer) -> {
					aliceIncomingCount.incrementAndGet();
					return new PeerChannelListener() {};
				})
				.build();
			 PeerChannelManager bobMgr = PeerChannelManager.builder(vertx, bobId, bus.endpoint(bobId))
				.config(loopbackConfig())
				.incomingHandler((from, offer) -> {
					// Immediately call openChannel(aliceId) while Bob's inbound answerer handshake is pending.
					bobMgrRef.get().openChannel(aliceId, new PeerChannelListener() {})
							.whenComplete((ch, err) -> {
								if (err != null) {
									bobOutboundFuture.completeExceptionally(err);
								} else {
									bobOutboundFuture.complete(ch);
								}
							});
					return new PeerChannelListener() {};
				})
				.build()) {
			bobMgrRef.set(bobMgr);

			PeerChannel aliceToBob = aliceMgr.openChannel(bobId, new PeerChannelListener() {}).get(15, TimeUnit.SECONDS);
			PeerChannel bobToAlice = bobOutboundFuture.get(15, TimeUnit.SECONDS);

			assertEquals(ChannelState.CONNECTED, aliceToBob.getState());
			assertEquals(ChannelState.CONNECTED, bobToAlice.getState());
			assertEquals(1, aliceIncomingCount.get());

			// Bob's ANSWER for Alice's offer must be emitted BEFORE Bob's queued outbound OFFER.
			int firstAnswerIdx = -1;
			int firstOfferIdx = -1;
			for (int i = 0; i < bobToAliceSignals.size(); i++) {
				SignalType t = bobToAliceSignals.get(i).getType();
				if (t == SignalType.ANSWER && firstAnswerIdx < 0) {
					firstAnswerIdx = i;
				} else if (t == SignalType.OFFER && firstOfferIdx < 0) {
					firstOfferIdx = i;
				}
			}
			assertTrue(firstAnswerIdx >= 0 && firstOfferIdx > firstAnswerIdx,
					"Bob's ANSWER must precede Bob's deferred outbound OFFER (answerIdx="
							+ firstAnswerIdx + ", offerIdx=" + firstOfferIdx + ")");

			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void serializesDistinctInboundOffersAndDisposesUnusedChannelsSilently() throws Exception {
		Id aliceId = Id.random();
		Id bobId = Id.random();

		// 1. Verify disposeUnusedSilently() invokes no listener callbacks at all.
		AtomicInteger spuriousCallbacks = new AtomicInteger();
		byte[] dummySid = new byte[SignalMessage.SESSION_ID_BYTES];
		Arrays.fill(dummySid, (byte) 0x19);
		PeerChannel unused = new PeerChannel(
				vertx, aliceId, bobId, dummySid, true, 1L, null, loopbackConfig(),
				new SignalingChannel() {
					@Override
					public CompletableFuture<Void> send(Id remotePeerId, SignalMessage message) {
						return CompletableFuture.completedFuture(null);
					}

					@Override
					public AutoCloseable onMessage(BiConsumer<Id, SignalMessage> listener) {
						return () -> {};
					}
				},
				() -> CompletableFuture.completedFuture(List.of()),
				new PeerChannelListener() {
					@Override
					public void onStateChanged(PeerChannel channel, @NonNull ChannelState state) {
						spuriousCallbacks.incrementAndGet();
					}

					@Override
					public void onClosed(PeerChannel channel, Throwable cause) {
						spuriousCallbacks.incrementAndGet();
					}
				},
				ch -> spuriousCallbacks.incrementAndGet());
		unused.disposeUnusedSilently();
		Thread.sleep(50);
		assertEquals(0, spuriousCallbacks.get(),
				"disposeUnusedSilently() must not invoke onStateChanged, onClosed, or onTerminateCallback");

		// 2. Two distinct concurrent inbound OFFERs from the same peer are serialized so ANSWER #2
		//    is never published while inbound handshake #1 is still pending.
		List<BiConsumer<Id, SignalMessage>> aliceListeners = new CopyOnWriteArrayList<>();
		List<BiConsumer<Id, SignalMessage>> bobListeners = new CopyOnWriteArrayList<>();
		List<SignalMessage> bobAnswers = new CopyOnWriteArrayList<>();
		AtomicInteger connectedBeforeSecondAnswer = new AtomicInteger();
		AtomicInteger bobConnectedCount = new AtomicInteger();
		java.util.concurrent.ExecutorService deliveryExec = java.util.concurrent.Executors.newSingleThreadExecutor();
		try {
			SignalingChannel aliceEndpoint = new SignalingChannel() {
				@Override
				public CompletableFuture<Void> send(Id remotePeerId, SignalMessage message) {
					byte[] wire;
					try {
						wire = SignalCodec.encode(message);
					} catch (ChannelException e) {
						return CompletableFuture.failedFuture(e);
					}
					deliveryExec.execute(() -> {
						SignalMessage decoded;
						try {
							decoded = SignalCodec.decode(wire);
						} catch (ChannelException e) {
							throw new AssertionError(e);
						}
						for (BiConsumer<Id, SignalMessage> l : bobListeners) {
							l.accept(aliceId, decoded);
						}
					});
					return CompletableFuture.completedFuture(null);
				}

				@Override
				public AutoCloseable onMessage(BiConsumer<Id, SignalMessage> listener) {
					aliceListeners.add(listener);
					return () -> aliceListeners.remove(listener);
				}
			};
			SignalingChannel bobEndpoint = new SignalingChannel() {
				@Override
				public CompletableFuture<Void> send(Id remotePeerId, SignalMessage message) {
					if (message.getType() == SignalType.ANSWER) {
						bobAnswers.add(message);
						if (bobAnswers.size() == 2) {
							connectedBeforeSecondAnswer.set(bobConnectedCount.get());
						}
					}
					byte[] wire;
					try {
						wire = SignalCodec.encode(message);
					} catch (ChannelException e) {
						return CompletableFuture.failedFuture(e);
					}
					deliveryExec.execute(() -> {
						SignalMessage decoded;
						try {
							decoded = SignalCodec.decode(wire);
						} catch (ChannelException e) {
							throw new AssertionError(e);
						}
						for (BiConsumer<Id, SignalMessage> l : aliceListeners) {
							l.accept(bobId, decoded);
						}
					});
					return CompletableFuture.completedFuture(null);
				}

				@Override
				public AutoCloseable onMessage(BiConsumer<Id, SignalMessage> listener) {
					bobListeners.add(listener);
					return () -> bobListeners.remove(listener);
				}
			};

			// Two separate Alice managers sharing aliceId simulate a remote peer sending two
			// distinct OFFERs concurrently without serializing them.
			try (PeerChannelManager aliceMgr1 = PeerChannelManager.builder(vertx, aliceId, aliceEndpoint)
					.config(loopbackConfig())
					.build();
				 PeerChannelManager aliceMgr2 = PeerChannelManager.builder(vertx, aliceId, aliceEndpoint)
					.config(loopbackConfig())
					.build();
				 PeerChannelManager bobMgr = PeerChannelManager.builder(vertx, bobId, bobEndpoint)
					.config(loopbackConfig())
					.incomingHandler((from, offer) -> new PeerChannelListener() {
						@Override
						public void onStateChanged(PeerChannel channel, @NonNull ChannelState state) {
							if (state == ChannelState.CONNECTED) {
								bobConnectedCount.incrementAndGet();
							}
						}
					})
					.build()) {

				CompletableFuture<PeerChannel> ch1Fut = aliceMgr1.openChannel(bobId, new PeerChannelListener() {});
				CompletableFuture<PeerChannel> ch2Fut = aliceMgr2.openChannel(bobId, new PeerChannelListener() {});

				PeerChannel ch1 = ch1Fut.get(20, TimeUnit.SECONDS);
				PeerChannel ch2 = ch2Fut.get(20, TimeUnit.SECONDS);
				assertEquals(ChannelState.CONNECTED, ch1.getState());
				assertEquals(ChannelState.CONNECTED, ch2.getState());
				assertEquals(2, bobAnswers.size());
				assertEquals(1, connectedBeforeSecondAnswer.get(),
						"Second distinct inbound OFFER must not publish its ANSWER until the first inbound finishes");

				aliceMgr1.closeAll().get(5, TimeUnit.SECONDS);
				aliceMgr2.closeAll().get(5, TimeUnit.SECONDS);
				bobMgr.closeAll().get(5, TimeUnit.SECONDS);
			}
		} finally {
			deliveryExec.shutdownNow();
		}
	}

	@Test
	void promotedOfferHonorsCloseDuringHandlerAndRejectionSendThrowReleasesReservation() throws Exception {
		Id aliceId = Id.random();
		Id bobId = Id.random();

		// 1. CLOSE arriving while a promoted queued offer is inside incomingHandler cancels it and releases reservation.
		List<BiConsumer<Id, SignalMessage>> bobSinks = new CopyOnWriteArrayList<>();
		CountDownLatch bobSentOutboundOffer = new CountDownLatch(1);
		SignalingChannel manualSig = new SignalingChannel() {
			@Override
			public CompletableFuture<Void> send(Id remotePeerId, SignalMessage message) {
				if (message.getType() == SignalType.OFFER) {
					bobSentOutboundOffer.countDown();
				}
				return CompletableFuture.completedFuture(null);
			}

			@Override
			public AutoCloseable onMessage(BiConsumer<Id, SignalMessage> listener) {
				bobSinks.add(listener);
				return () -> bobSinks.remove(listener);
			}
		};

		byte[] sid1 = new byte[SignalMessage.SESSION_ID_BYTES];
		Arrays.fill(sid1, (byte) 0x31);
		byte[] sid2 = new byte[SignalMessage.SESSION_ID_BYTES];
		Arrays.fill(sid2, (byte) 0x32);
		byte[] fp = new byte[SignalMessage.FINGERPRINT_BYTES];
		Arrays.fill(fp, (byte) 0x44);

		CountDownLatch offer2InHandler = new CountDownLatch(1);
		CountDownLatch releaseOffer2Handler = new CountDownLatch(1);
		AtomicInteger offer2ClosedCallbacks = new AtomicInteger();

		try (PeerChannelManager bobMgr = PeerChannelManager.builder(vertx, bobId, manualSig)
				.config(loopbackConfig())
				.incomingHandler((from, offer) -> {
					if (Arrays.equals(sid2, offer.getSessionId())) {
						offer2InHandler.countDown();
						try {
							releaseOffer2Handler.await(5, TimeUnit.SECONDS);
						} catch (InterruptedException e) {
							Thread.currentThread().interrupt();
						}
						return new PeerChannelListener() {
							@Override
							public void onClosed(PeerChannel channel, Throwable cause) {
								offer2ClosedCallbacks.incrementAndGet();
							}
						};
					}
					return new PeerChannelListener() {};
				})
				.build()) {

			BiConsumer<Id, SignalMessage> sink = bobSinks.get(0);
			SignalMessage offer1 = SignalMessage.builder(SignalType.OFFER, sid1)
					.iceCredentials("ufrag1", "password1111111111111111")
					.certFingerprint(fp)
					.tieBreaker(10L)
					.createdAt(System.currentTimeMillis() / 1000L)
					.build();
			SignalMessage offer2 = SignalMessage.builder(SignalType.OFFER, sid2)
					.iceCredentials("ufrag2", "password2222222222222222")
					.certFingerprint(fp)
					.tieBreaker(20L)
					.createdAt(System.currentTimeMillis() / 1000L)
					.build();

			// Admit offer1, queue offer2 behind it, then cancel offer1 so offer2 is promoted.
			sink.accept(aliceId, offer1);
			assertEquals(1, bobMgr.getActiveChannels().size());
			sink.accept(aliceId, offer2);

			// Deliver CLOSE(sid1) asynchronously so offer2's blocking incomingHandler runs off the test thread.
			CompletableFuture<Void> close1 = CompletableFuture.runAsync(() ->
					sink.accept(aliceId, SignalMessage.builder(SignalType.CLOSE, sid1).reasonCode(0).build()));
			assertTrue(offer2InHandler.await(5, TimeUnit.SECONDS), "offer2 must be promoted when offer1 closes");

			// While offer2 is inside incomingHandler, deliver CLOSE(sid2) and queue an outbound open.
			sink.accept(aliceId, SignalMessage.builder(SignalType.CLOSE, sid2).reasonCode(0).build());
			CompletableFuture<PeerChannel> bobOutbound = bobMgr.openChannel(aliceId, new PeerChannelListener() {});

			releaseOffer2Handler.countDown();
			close1.get(5, TimeUnit.SECONDS);

			// offer2 must have been canceled without creating a channel, and bobOutbound must start promptly.
			assertTrue(bobSentOutboundOffer.await(5, TimeUnit.SECONDS),
					"Queued outbound open must start once canceled promoted offer releases reservation");
			assertEquals(0, offer2ClosedCallbacks.get(), "Canceled promoted offer must not start an answerer");

			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
			assertThrows(CompletionException.class, bobOutbound::join);
		}

		// 2. Synchronous throw from signaling.send() during rejection must still release inbound reservation.
		List<BiConsumer<Id, SignalMessage>> rejectSinks = new CopyOnWriteArrayList<>();
		CountDownLatch outboundStartedAfterRejectThrow = new CountDownLatch(1);
		SignalingChannel throwingRejectSig = new SignalingChannel() {
			@Override
			public CompletableFuture<Void> send(Id remotePeerId, SignalMessage message) {
				if (message.getType() == SignalType.CLOSE) {
					throw new java.util.concurrent.RejectedExecutionException("signaling executor full");
				}
				if (message.getType() == SignalType.OFFER) {
					outboundStartedAfterRejectThrow.countDown();
				}
				return CompletableFuture.completedFuture(null);
			}

			@Override
			public AutoCloseable onMessage(BiConsumer<Id, SignalMessage> listener) {
				rejectSinks.add(listener);
				return () -> rejectSinks.remove(listener);
			}
		};

		try (PeerChannelManager bobMgr = PeerChannelManager.builder(vertx, bobId, throwingRejectSig)
				.config(loopbackConfig())
				.incomingHandler((from, offer) -> null)
				.build()) {
			byte[] sid3 = new byte[SignalMessage.SESSION_ID_BYTES];
			Arrays.fill(sid3, (byte) 0x33);
			SignalMessage offer3 = SignalMessage.builder(SignalType.OFFER, sid3)
					.iceCredentials("ufrag3", "password3333333333333333")
					.certFingerprint(fp)
					.tieBreaker(30L)
					.createdAt(System.currentTimeMillis() / 1000L)
					.build();

			// Rejection send throws synchronously, yet inbound reservation must be released.
			rejectSinks.get(0).accept(aliceId, offer3);

			CompletableFuture<PeerChannel> outbound = bobMgr.openChannel(aliceId, new PeerChannelListener() {});
			assertTrue(outboundStartedAfterRejectThrow.await(5, TimeUnit.SECONDS),
					"openChannel() must not stall after rejection signaling.send() throws synchronously");

			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
			assertThrows(CompletionException.class, outbound::join);
		}
	}

	@Test
	void queuedOfferRetainsRefreshedOfferSnapshotsAndSurvivesEnqueuePromotionRace() throws Exception {
		Id aliceId = Id.random();
		Id bobId = Id.random();
		byte[] fp = new byte[SignalMessage.FINGERPRINT_BYTES];
		Arrays.fill(fp, (byte) 0x55);

		// 1. Refreshed cumulative OFFER snapshot arriving while queued must merge candidates + eoc.
		List<BiConsumer<Id, SignalMessage>> bobSinks = new CopyOnWriteArrayList<>();
		SignalingChannel manualSig = new SignalingChannel() {
			@Override
			public CompletableFuture<Void> send(Id remotePeerId, SignalMessage message) {
				return CompletableFuture.completedFuture(null);
			}

			@Override
			public AutoCloseable onMessage(BiConsumer<Id, SignalMessage> listener) {
				bobSinks.add(listener);
				return () -> bobSinks.remove(listener);
			}
		};

		byte[] sid1 = new byte[SignalMessage.SESSION_ID_BYTES];
		Arrays.fill(sid1, (byte) 0x61);
		byte[] sid2 = new byte[SignalMessage.SESSION_ID_BYTES];
		Arrays.fill(sid2, (byte) 0x62);
		CompletableFuture<SignalMessage> promotedOffer2 = new CompletableFuture<>();

		try (PeerChannelManager bobMgr = PeerChannelManager.builder(vertx, bobId, manualSig)
				.config(loopbackConfig())
				.incomingHandler((from, offer) -> {
					if (Arrays.equals(sid2, offer.getSessionId())) {
						promotedOffer2.complete(offer);
					}
					return new PeerChannelListener() {};
				})
				.build()) {
			BiConsumer<Id, SignalMessage> sink = bobSinks.get(0);
			SignalMessage offer1 = SignalMessage.builder(SignalType.OFFER, sid1)
					.iceCredentials("ufrag1", "password1111111111111111")
					.certFingerprint(fp)
					.tieBreaker(10L)
					.createdAt(System.currentTimeMillis() / 1000L)
					.build();
			SignalMessage offer2Initial = SignalMessage.builder(SignalType.OFFER, sid2)
					.iceCredentials("ufrag2", "password2222222222222222")
					.certFingerprint(fp)
					.tieBreaker(20L)
					.createdAt(System.currentTimeMillis() / 1000L)
					.build();
			SignalCandidate cand = new SignalCandidate(1, CandidateType.HOST,
					io.bosonnetwork.ice.TransportType.UDP, 2130706431L,
					new InetSocketAddress(InetAddress.getByName("192.0.2.99"), 54321));
			SignalMessage offer2Refreshed = SignalMessage.builder(SignalType.OFFER, sid2)
					.iceCredentials("ufrag2", "password2222222222222222")
					.certFingerprint(fp)
					.addCandidate(cand)
					.endOfCandidates(true)
					.tieBreaker(20L)
					.createdAt(System.currentTimeMillis() / 1000L)
					.build();

			sink.accept(aliceId, offer1);
			sink.accept(aliceId, offer2Initial);
			sink.accept(aliceId, offer2Refreshed);
			sink.accept(aliceId, SignalMessage.builder(SignalType.CLOSE, sid1).reasonCode(0).build());

			SignalMessage got = promotedOffer2.get(5, TimeUnit.SECONDS);
			assertEquals(1, got.getCandidates().size(),
					"Refreshed OFFER snapshot must merge candidates into queued offer before promotion");
			assertTrue(got.isEndOfCandidates(),
					"Refreshed OFFER snapshot must preserve endOfCandidates into queued offer");

			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}

		// 2. Concurrent enqueue of offerB while offerA finishes must never drop offerB.
		List<BiConsumer<Id, SignalMessage>> raceSinks = new CopyOnWriteArrayList<>();
		SignalingChannel raceSig = new SignalingChannel() {
			@Override
			public CompletableFuture<Void> send(Id remotePeerId, SignalMessage message) {
				return CompletableFuture.completedFuture(null);
			}

			@Override
			public AutoCloseable onMessage(BiConsumer<Id, SignalMessage> listener) {
				raceSinks.add(listener);
				return () -> raceSinks.remove(listener);
			}
		};

		for (int i = 0; i < 20; i++) {
			byte[] sidA = new byte[SignalMessage.SESSION_ID_BYTES];
			Arrays.fill(sidA, (byte) (0x80 + i));
			byte[] sidB = new byte[SignalMessage.SESSION_ID_BYTES];
			Arrays.fill(sidB, (byte) (0xA0 + i));
			CompletableFuture<Boolean> sawB = new CompletableFuture<>();
			raceSinks.clear();

			try (PeerChannelManager bobMgr = PeerChannelManager.builder(vertx, bobId, raceSig)
					.config(loopbackConfig())
					.incomingHandler((from, offer) -> {
						if (Arrays.equals(sidB, offer.getSessionId())) {
							sawB.complete(true);
						}
						return new PeerChannelListener() {};
					})
					.build()) {
				BiConsumer<Id, SignalMessage> sink = raceSinks.get(0);
				long nowSec = System.currentTimeMillis() / 1000L;
				SignalMessage offerA = SignalMessage.builder(SignalType.OFFER, sidA)
						.iceCredentials("ufragA", "passwordAAAAAAAAAAAAAAAA")
						.certFingerprint(fp)
						.tieBreaker(100L + i)
						.createdAt(nowSec)
						.build();
				SignalMessage offerB = SignalMessage.builder(SignalType.OFFER, sidB)
						.iceCredentials("ufragB", "passwordBBBBBBBBBBBBBBBB")
						.certFingerprint(fp)
						.tieBreaker(200L + i)
						.createdAt(nowSec)
						.build();

				sink.accept(aliceId, offerA);
				CountDownLatch go = new CountDownLatch(1);
				CompletableFuture<Void> tCloseA = CompletableFuture.runAsync(() -> {
					try {
						go.await(5, TimeUnit.SECONDS);
					} catch (InterruptedException e) {
						Thread.currentThread().interrupt();
					}
					sink.accept(aliceId, SignalMessage.builder(SignalType.CLOSE, sidA).reasonCode(0).build());
				});
				CompletableFuture<Void> tOfferB = CompletableFuture.runAsync(() -> {
					try {
						go.await(5, TimeUnit.SECONDS);
					} catch (InterruptedException e) {
						Thread.currentThread().interrupt();
					}
					sink.accept(aliceId, offerB);
				});
				go.countDown();
				CompletableFuture.allOf(tCloseA, tOfferB).get(5, TimeUnit.SECONDS);
				assertTrue(sawB.get(5, TimeUnit.SECONDS),
						"Queued offerB must never be dropped when enqueue races with offerA completion (iter=" + i + ")");

				bobMgr.closeAll().get(5, TimeUnit.SECONDS);
			}
		}

		// 3. Retransmitted empty OFFER arriving while a queued entry already has CANDIDATES + eoc
		//    must preserve those queued candidates even when racing with promotion.
		SignalCandidate queuedCand = new SignalCandidate(1, CandidateType.HOST,
				io.bosonnetwork.ice.TransportType.UDP, 2130706431L,
				new InetSocketAddress(InetAddress.getByName("192.0.2.101"), 55555));
		for (int i = 0; i < 20; i++) {
			byte[] sidA = new byte[SignalMessage.SESSION_ID_BYTES];
			Arrays.fill(sidA, (byte) (0x40 + i));
			byte[] sidB = new byte[SignalMessage.SESSION_ID_BYTES];
			Arrays.fill(sidB, (byte) (0xC0 + i));
			CompletableFuture<SignalMessage> admittedB = new CompletableFuture<>();
			raceSinks.clear();

			try (PeerChannelManager bobMgr = PeerChannelManager.builder(vertx, bobId, raceSig)
					.config(loopbackConfig())
					.incomingHandler((from, offer) -> {
						if (Arrays.equals(sidB, offer.getSessionId())) {
							admittedB.complete(offer);
						}
						return new PeerChannelListener() {};
					})
					.build()) {
				BiConsumer<Id, SignalMessage> sink = raceSinks.get(0);
				long nowSec = System.currentTimeMillis() / 1000L;
				SignalMessage offerA = SignalMessage.builder(SignalType.OFFER, sidA)
						.iceCredentials("ufragA", "passwordAAAAAAAAAAAAAAAA")
						.certFingerprint(fp)
						.tieBreaker(300L + i)
						.createdAt(nowSec)
						.build();
				SignalMessage offerBEmpty = SignalMessage.builder(SignalType.OFFER, sidB)
						.iceCredentials("ufragB", "passwordBBBBBBBBBBBBBBBB")
						.certFingerprint(fp)
						.tieBreaker(400L + i)
						.createdAt(nowSec)
						.build();
				SignalMessage candsB = SignalMessage.builder(SignalType.CANDIDATES, sidB)
						.addCandidate(queuedCand)
						.endOfCandidates(true)
						.build();

				sink.accept(aliceId, offerA);
				sink.accept(aliceId, offerBEmpty);
				sink.accept(aliceId, candsB);

				CountDownLatch go = new CountDownLatch(1);
				CompletableFuture<Void> tCloseA = CompletableFuture.runAsync(() -> {
					try {
						go.await(5, TimeUnit.SECONDS);
					} catch (InterruptedException e) {
						Thread.currentThread().interrupt();
					}
					sink.accept(aliceId, SignalMessage.builder(SignalType.CLOSE, sidA).reasonCode(0).build());
				});
				CompletableFuture<Void> tRetransmitB = CompletableFuture.runAsync(() -> {
					try {
						go.await(5, TimeUnit.SECONDS);
					} catch (InterruptedException e) {
						Thread.currentThread().interrupt();
					}
					sink.accept(aliceId, offerBEmpty);
				});
				go.countDown();
				CompletableFuture.allOf(tCloseA, tRetransmitB).get(5, TimeUnit.SECONDS);

				SignalMessage gotB = admittedB.get(5, TimeUnit.SECONDS);
				assertEquals(1, gotB.getCandidates().size(),
						"Retransmitted empty OFFER must not discard queued CANDIDATES during promotion (iter=" + i + ")");
				assertTrue(gotB.isEndOfCandidates(),
						"Retransmitted empty OFFER must not discard queued endOfCandidates (iter=" + i + ")");

				bobMgr.closeAll().get(5, TimeUnit.SECONDS);
			}
		}
	}

	// ---- Test helpers ---------------------------------------------------------------------------

	private static CompletableFuture<byte[]> readAllStream(PeerStream stream) {
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		return readNext(stream, out);
	}

	private static CompletableFuture<byte[]> readNext(PeerStream stream, ByteArrayOutputStream out) {
		return stream.read().thenCompose(chunk -> {
			if (chunk == null) {
				return CompletableFuture.completedFuture(out.toByteArray());
			}
			out.write(chunk, 0, chunk.length);
			return readNext(stream, out);
		});
	}

	private static byte[] sha256(byte[] data) {
		try {
			return MessageDigest.getInstance("SHA-256").digest(data);
		} catch (Exception e) {
			throw new AssertionError(e);
		}
	}

	/**
	 * In-memory signaling bus that serializes every message through {@link SignalCodec} on the wire
	 * and delivers asynchronously to simulate real network signaling.
	 */
	private static final class InMemorySignalingBus implements AutoCloseable {
		private final Map<Id, BiConsumer<Id, SignalMessage>> endpoints = new ConcurrentHashMap<>();
		private final Map<Id, java.util.concurrent.ExecutorService> queues = new ConcurrentHashMap<>();
		private volatile BiFunction<Id, SignalMessage, SignalMessage> interceptor;

		InMemorySignalingBus() {
			this(null);
		}

		InMemorySignalingBus(BiFunction<Id, SignalMessage, SignalMessage> interceptor) {
			this.interceptor = interceptor;
		}

		void setInterceptor(BiFunction<Id, SignalMessage, SignalMessage> interceptor) {
			this.interceptor = interceptor;
		}

		@Override
		public void close() {
			for (java.util.concurrent.ExecutorService q : queues.values()) {
				q.shutdownNow();
			}
			queues.clear();
			endpoints.clear();
		}

		SignalingChannel endpoint(Id localId) {
			return new SignalingChannel() {
				@Override
				public CompletableFuture<Void> send(Id remotePeerId, SignalMessage message) {
					byte[] wire;
					try {
						wire = SignalCodec.encode(message);
					} catch (ChannelException e) {
						return CompletableFuture.failedFuture(e);
					}
					java.util.concurrent.ExecutorService q = queues.computeIfAbsent(remotePeerId,
							k -> java.util.concurrent.Executors.newSingleThreadExecutor(r -> {
								Thread t = new Thread(r, "signal-bus");
								t.setDaemon(true);
								return t;
							}));
					q.execute(() -> {
						SignalMessage decoded;
						try {
							decoded = SignalCodec.decode(wire);
						} catch (ChannelException e) {
							throw new AssertionError(e);
						}
						BiFunction<Id, SignalMessage, SignalMessage> fn = interceptor;
						if (fn != null) {
							decoded = fn.apply(localId, decoded);
							if (decoded == null) {
								return;
							}
						}
						BiConsumer<Id, SignalMessage> handler = endpoints.get(remotePeerId);
						if (handler != null) {
							handler.accept(localId, decoded);
						}
					});
					return CompletableFuture.completedFuture(null);
				}

				@Override
				public AutoCloseable onMessage(BiConsumer<Id, SignalMessage> handler) {
					endpoints.put(localId, handler);
					return () -> endpoints.remove(localId, handler);
				}
			};
		}
	}

	/**
	 * Real loopback UDP RFC 8656 TURN server supporting Allocate (401 + 200), CreatePermission,
	 * ChannelBind, Send/Data Indications, ChannelData, and Refresh(Lifetime=0) DELETE.
	 */
	private static final class LocalTurnUdpServer implements AutoCloseable {
		private static final int MAGIC_COOKIE = 0x2112A442;

		private final DatagramSocket serverSocket;
		private final DatagramSocket relaySocket;
		private final InetSocketAddress relayAddr;
		private final String realm;
		private final String nonce = "boson-datachannel-test-nonce";
		private final byte[] key;

		private final AtomicReference<InetSocketAddress> allocatedClient = new AtomicReference<>();
		private final Map<Integer, InetSocketAddress> channels = new ConcurrentHashMap<>();
		private final Map<InetSocketAddress, Integer> peerToChannel = new ConcurrentHashMap<>();
		private final AtomicBoolean deleted = new AtomicBoolean();
		private final CountDownLatch deleteLatch = new CountDownLatch(1);

		private LocalTurnUdpServer(DatagramSocket serverSocket, DatagramSocket relaySocket,
				InetAddress bindIp, String realm, String user, String pass) throws Exception {
			this.serverSocket = serverSocket;
			this.relaySocket = relaySocket;
			this.relayAddr = new InetSocketAddress(bindIp,
					relaySocket.localAddress().port());
			this.realm = realm;
			MessageDigest md5 = MessageDigest.getInstance("MD5");
			this.key = md5.digest((user + ":" + realm + ":" + pass).getBytes(StandardCharsets.UTF_8));

			serverSocket.handler(pkt -> {
				try {
					InetSocketAddress client = new InetSocketAddress(
							InetAddress.getByName(pkt.sender().hostAddress()), pkt.sender().port());
					handleClientPacket(client, pkt.data().getBytes());
				} catch (Exception ignored) {
				}
			});

			relaySocket.handler(pkt -> {
				try {
					InetSocketAddress peer = new InetSocketAddress(
							InetAddress.getByName(pkt.sender().hostAddress()), pkt.sender().port());
					handlePeerPacket(peer, pkt.data().getBytes());
				} catch (Exception ignored) {
				}
			});
		}

		static LocalTurnUdpServer start(Vertx vertx, InetAddress bindIp,
				String realm, String user, String pass) throws Exception {
			String host = bindIp.getHostAddress();
			DatagramSocket srv = vertx.createDatagramSocket();
			srv.listen(0, host).toCompletionStage().toCompletableFuture().get(5, TimeUnit.SECONDS);
			DatagramSocket rly = vertx.createDatagramSocket();
			rly.listen(0, host).toCompletionStage().toCompletableFuture().get(5, TimeUnit.SECONDS);
			return new LocalTurnUdpServer(srv, rly, bindIp, realm, user, pass);
		}

		int getPort() {
			return serverSocket.localAddress().port();
		}

		boolean awaitDelete(long timeout, TimeUnit unit) throws InterruptedException {
			return deleteLatch.await(timeout, unit) && deleted.get();
		}

		private void handleClientPacket(InetSocketAddress clientAddr, byte[] raw) throws Exception {
			if (raw.length >= 4 && (raw[0] & 0xC0) == 0x40) {
				int ch = ((raw[0] & 0xFF) << 8) | (raw[1] & 0xFF);
				int len = ((raw[2] & 0xFF) << 8) | (raw[3] & 0xFF);
				InetSocketAddress peer = channels.get(ch);
				if (peer != null && raw.length >= 4 + len) {
					byte[] payload = new byte[len];
					System.arraycopy(raw, 4, payload, 0, len);
					relaySocket.send(Buffer.buffer(payload), peer.getPort(), peer.getAddress().getHostAddress());
				}
				return;
			}
			if (raw.length < 20) {
				return;
			}
			int msgType = ((raw[0] & 0xFF) << 8) | (raw[1] & 0xFF);
			byte[] txId = new byte[12];
			System.arraycopy(raw, 8, txId, 0, 12);
			Map<Integer, byte[]> attrs = parseAttrs(raw);

			if (msgType == 0x0016) { // Send Indication
				InetSocketAddress peer = decodeXorAddr(attrs.get(0x0012));
				byte[] data = attrs.get(0x0013);
				if (peer != null && data != null) {
					relaySocket.send(Buffer.buffer(data), peer.getPort(), peer.getAddress().getHostAddress());
				}
				return;
			}

			byte[] reply = null;
			if (msgType == 0x0003) { // Allocate
				if (!attrs.containsKey(0x0008)) {
					ByteArrayOutputStream errAttrs = new ByteArrayOutputStream();
					writeAttr(errAttrs, 0x0009, new byte[]{0, 0, 4, 1, 'U', 'n', 'a', 'u', 't', 'h'});
					writeAttr(errAttrs, 0x0014, realm.getBytes(StandardCharsets.UTF_8));
					writeAttr(errAttrs, 0x0015, nonce.getBytes(StandardCharsets.UTF_8));
					reply = buildStun(0x0113, txId, errAttrs.toByteArray(), false);
				} else {
					allocatedClient.set(clientAddr);
					ByteArrayOutputStream ok = new ByteArrayOutputStream();
					writeAttr(ok, 0x0016, encodeXorAddr(relayAddr));
					writeAttr(ok, 0x000D, intBytes(600));
					writeAttr(ok, 0x0020, encodeXorAddr(clientAddr));
					reply = buildStun(0x0103, txId, ok.toByteArray(), true);
				}
			} else if (msgType == 0x0008) { // CreatePermission
				reply = buildStun(0x0108, txId, new byte[0], true);
			} else if (msgType == 0x0009) { // ChannelBind
				byte[] chBytes = attrs.get(0x000C);
				InetSocketAddress peer = decodeXorAddr(attrs.get(0x0012));
				if (chBytes != null && chBytes.length >= 2 && peer != null) {
					int ch = ((chBytes[0] & 0xFF) << 8) | (chBytes[1] & 0xFF);
					channels.put(ch, peer);
					peerToChannel.put(peer, ch);
				}
				reply = buildStun(0x0109, txId, new byte[0], true);
			} else if (msgType == 0x0004) { // Refresh
				byte[] lt = attrs.get(0x000D);
				int lifetime = (lt != null && lt.length == 4) ? ByteBuffer.wrap(lt).getInt() : 600;
				if (lifetime == 0) {
					deleted.set(true);
					deleteLatch.countDown();
				}
				ByteArrayOutputStream ok = new ByteArrayOutputStream();
				writeAttr(ok, 0x000D, intBytes(lifetime));
				reply = buildStun(0x0104, txId, ok.toByteArray(), true);
			}

			if (reply != null) {
				serverSocket.send(Buffer.buffer(reply), clientAddr.getPort(),
						clientAddr.getAddress().getHostAddress());
			}
		}

		private void handlePeerPacket(InetSocketAddress peerAddr, byte[] payload) throws Exception {
			InetSocketAddress client = allocatedClient.get();
			if (client == null) {
				return;
			}
			Integer ch = peerToChannel.get(peerAddr);
			byte[] wrapped;
			if (ch != null) {
				ByteBuffer bb = ByteBuffer.allocate(4 + payload.length);
				bb.putShort((short) ch.intValue());
				bb.putShort((short) payload.length);
				bb.put(payload);
				wrapped = bb.array();
			} else {
				byte[] txId = new byte[12];
				txId[0] = 0x55;
				ByteArrayOutputStream attrs = new ByteArrayOutputStream();
				writeAttr(attrs, 0x0012, encodeXorAddr(peerAddr));
				writeAttr(attrs, 0x0013, payload);
				wrapped = buildStun(0x0017, txId, attrs.toByteArray(), false);
			}
			serverSocket.send(Buffer.buffer(wrapped), client.getPort(), client.getAddress().getHostAddress());
		}

		private byte[] buildStun(int type, byte[] txId, byte[] body, boolean sign) throws Exception {
			int msgLen = body.length + (sign ? 24 : 0);
			ByteBuffer bb = ByteBuffer.allocate(20 + msgLen);
			bb.putShort((short) type);
			bb.putShort((short) msgLen);
			bb.putInt(MAGIC_COOKIE);
			bb.put(txId);
			bb.put(body);
			if (sign) {
				Mac mac = Mac.getInstance("HmacSHA1");
				mac.init(new SecretKeySpec(key, "HmacSHA1"));
				mac.update(bb.array(), 0, 20 + body.length);
				byte[] digest = mac.doFinal();
				bb.putShort((short) 0x0008);
				bb.putShort((short) 20);
				bb.put(digest);
			}
			return bb.array();
		}

		private static Map<Integer, byte[]> parseAttrs(byte[] raw) {
			Map<Integer, byte[]> out = new ConcurrentHashMap<>();
			int msgLen = ((raw[2] & 0xFF) << 8) | (raw[3] & 0xFF);
			int pos = 20;
			int end = Math.min(raw.length, 20 + msgLen);
			while (pos + 4 <= end) {
				int attrType = ((raw[pos] & 0xFF) << 8) | (raw[pos + 1] & 0xFF);
				int attrLen = ((raw[pos + 2] & 0xFF) << 8) | (raw[pos + 3] & 0xFF);
				pos += 4;
				if (pos + attrLen > end) {
					break;
				}
				byte[] val = new byte[attrLen];
				System.arraycopy(raw, pos, val, 0, attrLen);
				out.putIfAbsent(attrType, val);
				pos += (attrLen + 3) & ~3;
			}
			return out;
		}

		private static void writeAttr(ByteArrayOutputStream out, int type, byte[] value) {
			out.write((type >>> 8) & 0xFF);
			out.write(type & 0xFF);
			out.write((value.length >>> 8) & 0xFF);
			out.write(value.length & 0xFF);
			out.write(value, 0, value.length);
			int pad = (4 - (value.length % 4)) % 4;
			for (int i = 0; i < pad; i++) {
				out.write(0);
			}
		}

		private static byte[] intBytes(int v) {
			return ByteBuffer.allocate(4).putInt(v).array();
		}

		private static byte[] encodeXorAddr(InetSocketAddress addr) {
			byte[] ip = addr.getAddress().getAddress();
			int xPort = addr.getPort() ^ (MAGIC_COOKIE >>> 16);
			ByteBuffer bb = ByteBuffer.allocate(8);
			bb.put((byte) 0);
			bb.put((byte) 1);
			bb.putShort((short) xPort);
			byte[] cookie = intBytes(MAGIC_COOKIE);
			for (int i = 0; i < 4; i++) {
				bb.put((byte) (ip[i] ^ cookie[i]));
			}
			return bb.array();
		}

		private static InetSocketAddress decodeXorAddr(byte[] val) throws Exception {
			if (val == null || val.length < 8 || val[1] != 1) {
				return null;
			}
			int xPort = ((val[2] & 0xFF) << 8) | (val[3] & 0xFF);
			int port = xPort ^ (MAGIC_COOKIE >>> 16);
			byte[] cookie = intBytes(MAGIC_COOKIE);
			byte[] ip = new byte[4];
			for (int i = 0; i < 4; i++) {
				ip[i] = (byte) (val[4 + i] ^ cookie[i]);
			}
			return new InetSocketAddress(InetAddress.getByAddress(ip), port);
		}

		@Override
		public void close() {
			serverSocket.close();
			relaySocket.close();
		}
	}
}
