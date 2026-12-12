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
import java.util.Objects;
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

import io.vertx.core.Future;
import io.vertx.core.Vertx;
import io.vertx.core.buffer.Buffer;
import io.vertx.core.datagram.DatagramSocket;
import io.vertx.core.net.NetClient;
import io.vertx.core.net.NetServer;
import io.vertx.core.net.NetSocket;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import io.bosonnetwork.Id;
import io.bosonnetwork.crypto.CryptoIdentity;
import io.bosonnetwork.ice.CandidateType;
import io.bosonnetwork.ice.SelectedPair;
import io.bosonnetwork.ice.TransportType;
import io.bosonnetwork.utils.StringUtils;
import io.bosonnetwork.vertx.ContextualFuture;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DataChannelIntegrationTest {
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
			while (ifaces.hasMoreElements()) {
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

	private static DataChannelConfig loopbackConfig() {
		return DataChannelConfig.builder()
				.connectTimeout(Duration.ofSeconds(15))
				.idleTimeout(Duration.ofSeconds(15))
				.keepaliveInterval(Duration.ofSeconds(5))
				.bindAddresses(List.of(localNonLoopbackIpv4()))
				.build();
	}

	@Test
	void connectAndExchangeBidirectionalAndUnidirectionalStreams() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		InMemorySignalingBus bus = newBus();

		CompletableFuture<DataChannel> bobChannelFuture = new CompletableFuture<>();
		CompletableFuture<byte[]> bobBidiReceived = new CompletableFuture<>();
		CompletableFuture<byte[]> aliceUniReceived = new CompletableFuture<>();

		DataChannelListener aliceListener = new DataChannelListener() {
			@Override
			public void onStream(DataChannel channel, DataStream stream) {
				readAllStream(stream).whenComplete((bytes, err) -> {
					if (err != null) {
						aliceUniReceived.completeExceptionally(err);
					} else {
						aliceUniReceived.complete(bytes);
					}
				});
			}
		};

		DataChannelListener bobListener = new DataChannelListener() {
			@Override
			public void onStateChanged(DataChannel channel, @NonNull ChannelState state) {
				if (state == ChannelState.CONNECTED) {
					bobChannelFuture.complete(channel);
				}
			}

			@Override
			public void onStream(DataChannel channel, DataStream stream) {
				readAllStream(stream).thenCompose(bytes -> {
					bobBidiReceived.complete(bytes);
					Buffer reply = Buffer.buffer("echo:" + new String(bytes, StandardCharsets.UTF_8));
					return stream.end(reply).toCompletionStage();
				});
			}
		};

		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus.endpoint(alice.getId()))
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(loopbackConfig())
				.build();
			 DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus.endpoint(bob.getId()))
					.userId(bob.getId())
					.deviceIdentity(bob)
					.config(loopbackConfig())
					.incomingHandler((from, offer) -> bobListener)
					.build()) {

			DataChannel aliceCh = aliceMgr.openChannel(bob.getId(), aliceListener).get(15, TimeUnit.SECONDS);
			DataChannel bobCh = bobChannelFuture.get(15, TimeUnit.SECONDS);

			assertTrue(aliceCh.isConnected());
			assertTrue(bobCh.isConnected());
			assertEquals(DataChannelConfig.DEFAULT_ALPN, aliceCh.getAlpn());
			assertEquals(DataChannelConfig.DEFAULT_ALPN, bobCh.getAlpn());
			assertNotNull(aliceCh.getSelectedPair());

			// Bidirectional stream Alice -> Bob -> Alice
			DataStream bidi = aliceCh.openStream().get(5, TimeUnit.SECONDS);
			assertTrue(bidi.isBidirectional());
			assertTrue(bidi.isLocalInitiated());
			byte[] req = "hello-boson-datachannel".getBytes(StandardCharsets.UTF_8);
			await(bidi.end(Buffer.buffer(req)), 5, TimeUnit.SECONDS);

			assertArrayEquals(req, bobBidiReceived.get(5, TimeUnit.SECONDS));
			byte[] reply = readAllStream(bidi).get(5, TimeUnit.SECONDS);
			assertEquals("echo:hello-boson-datachannel", new String(reply, StandardCharsets.UTF_8));

			// Unidirectional stream Bob -> Alice
			DataStream uni = bobCh.openUnidirectionalStream().get(5, TimeUnit.SECONDS);
			assertTrue(uni.isWritable());
			assertFalse(uni.isReadable());
			assertThrows(IllegalStateException.class, () -> uni.handler(buf -> {}));
			assertThrows(IllegalStateException.class, uni::pause);
			byte[] uniPayload = "unidirectional-push-message".getBytes(StandardCharsets.UTF_8);
			await(uni.end(Buffer.buffer(uniPayload)), 5, TimeUnit.SECONDS);
			assertArrayEquals(uniPayload, aliceUniReceived.get(5, TimeUnit.SECONDS));

			aliceCh.close(0L, "done").get(5, TimeUnit.SECONDS);
			bobCh.close(0L, "done").get(5, TimeUnit.SECONDS);
			assertEquals(ChannelState.CLOSED, aliceCh.getState());
			assertEquals(ChannelState.CLOSED, bobCh.getState());
		}
	}

	@Test
	void largeStreamTransferExercisesFlowControlBackpressure() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		InMemorySignalingBus bus = newBus();

		DataChannelConfig tightWindowConfig = DataChannelConfig.builder()
				.connectTimeout(Duration.ofSeconds(15))
				.initialMaxData(128 * 1024L)
				.initialMaxStreamData(64 * 1024L)
				.streamReadBufferBytes(32 * 1024)
				.bindAddresses(List.of(localNonLoopbackIpv4()))
				.build();

		CompletableFuture<byte[]> bobReceivedHash = new CompletableFuture<>();

		DataChannelListener bobListener = new DataChannelListener() {
			@Override
			public void onStream(DataChannel channel, DataStream stream) {
				readAllStream(stream).whenComplete((bytes, err) -> {
					if (err != null) {
						bobReceivedHash.completeExceptionally(err);
					} else {
						bobReceivedHash.complete(sha256(bytes));
					}
				});
			}
		};

		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus.endpoint(alice.getId()))
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(tightWindowConfig)
				.build();
			 DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus.endpoint(bob.getId()))
					 .userId(bob.getId())
					 .deviceIdentity(bob)
					 .config(tightWindowConfig)
					 .incomingHandler((from, offer) -> bobListener)
					 .build()) {

			DataChannel aliceCh = aliceMgr.openChannel(bob.getId(), new DataChannelListener() {}).get(15, TimeUnit.SECONDS);

			// 2 MiB payload (> 32x per-stream flow-control window) sent in 32 KiB chunks.
			int totalBytes = 2 * 1024 * 1024;
			byte[] payload = new byte[totalBytes];
			new Random(123456789L).nextBytes(payload);
			byte[] expectedHash = sha256(payload);

			DataStream stream = aliceCh.openStream().get(5, TimeUnit.SECONDS);
			int chunkSize = 32 * 1024;
			for (int off = 0; off < totalBytes; off += chunkSize) {
				int len = Math.min(chunkSize, totalBytes - off);
				Buffer chunk = Buffer.buffer(len);
				chunk.appendBytes(payload, off, len);
				boolean fin = (off + len == totalBytes);
				await(fin ? stream.end(chunk) : stream.write(chunk), 15, TimeUnit.SECONDS);
			}

			byte[] actualHash = bobReceivedHash.get(20, TimeUnit.SECONDS);
			assertArrayEquals(expectedHash, actualHash);

			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void exchangeDatagramsAndRejectOversized() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		InMemorySignalingBus bus = newBus();

		CompletableFuture<byte[]> bobGotDgram = new CompletableFuture<>();
		CompletableFuture<byte[]> aliceGotDgram = new CompletableFuture<>();

		DataChannelListener aliceListener = new DataChannelListener() {
			@Override
			public void onDatagram(DataChannel channel, byte[] datagram) {
				aliceGotDgram.complete(datagram);
			}
		};

		DataChannelListener bobListener = new DataChannelListener() {
			@Override
			public void onDatagram(DataChannel channel, byte[] datagram) {
				bobGotDgram.complete(datagram);
				channel.sendDatagram("pong-dgram".getBytes(StandardCharsets.UTF_8));
			}
		};

		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus.endpoint(alice.getId()))
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(loopbackConfig())
				.build();
			 DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus.endpoint(bob.getId()))
					 .userId(bob.getId())
					 .deviceIdentity(bob)
					 .config(loopbackConfig())
					 .incomingHandler((from, offer) -> bobListener)
					 .build()) {

			DataChannel aliceCh = aliceMgr.openChannel(bob.getId(), aliceListener).get(15, TimeUnit.SECONDS);
			long maxDgram = aliceCh.getMaxDatagramSize();
			assertTrue(maxDgram > 100, "Expected positive max datagram size, got " + maxDgram);

			byte[] ping = "ping-dgram".getBytes(StandardCharsets.UTF_8);
			aliceCh.sendDatagram(ping).get(5, TimeUnit.SECONDS);
			assertArrayEquals(ping, bobGotDgram.get(5, TimeUnit.SECONDS));
			assertEquals("pong-dgram", new String(aliceGotDgram.get(5, TimeUnit.SECONDS), StandardCharsets.UTF_8));

			byte[] oversized = new byte[(int) maxDgram + 100];
			CompletionException ex = assertThrows(CompletionException.class,
					() -> aliceCh.sendDatagram(oversized).join());
            assertInstanceOf(ChannelException.class, ex.getCause());
			assertEquals(ChannelException.ErrorCode.DATAGRAM_TOO_LARGE,
					((ChannelException) ex.getCause()).getCode());

			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void identityBindingAuthenticationPassesAndRejectsMismatch() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		CryptoIdentity impostor = new CryptoIdentity();

		DataChannelConfig strictConfig = DataChannelConfig.builder()
				.connectTimeout(Duration.ofSeconds(10))
				.requireIdentityBinding(true)
				.bindAddresses(List.of(localNonLoopbackIpv4()))
				.build();

		// Positive case: both sides sign ephemeral TLS certs with their Ed25519 identity keys.
		InMemorySignalingBus busOk = newBus();
		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, busOk.endpoint(alice.getId()))
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(strictConfig)
				.build();
			 DataChannelManager bobMgr = DataChannelManager.builder(vertx, busOk.endpoint(bob.getId()))
					 .userId(bob.getId())
					 .deviceIdentity(bob)
					 .config(strictConfig)
					 .incomingHandler((from, offer) -> new DataChannelListener() {})
					 .build()) {

			DataChannel ch = aliceMgr.openChannel(bob.getId(), new DataChannelListener() {}).get(15, TimeUnit.SECONDS);
			assertTrue(ch.isConnected());
			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}

		// Negative case: Bob presents a certificate bound to impostorKey instead of bob.getId().
		InMemorySignalingBus busBad = newBus();
		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, busBad.endpoint(alice.getId()))
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(strictConfig)
				.build();
			DataChannelManager bobMgr = DataChannelManager.builder(vertx, busBad.endpoint(bob.getId()))
					.userId(bob.getId())
					.deviceIdentity(impostor)
					.config(strictConfig)
					.incomingHandler((from, offer) -> new DataChannelListener() {})
					.build()) {

			CompletionException ex = assertThrows(CompletionException.class,
					() -> aliceMgr.openChannel(bob.getId(), new DataChannelListener() {}).join());
            assertInstanceOf(ChannelException.class, ex.getCause());
			assertEquals(ChannelException.ErrorCode.AUTH_FAILED,
					((ChannelException) ex.getCause()).getCode());
			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void fingerprintMismatchRejectedByQuicTls() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();

		// Tamper with ANSWER's certificate fingerprint in flight to simulate MITM / wrong cert.
		InMemorySignalingBus bus = newBus((from, msg) -> {
			if (msg.getType() == SignalType.ANSWER && msg.getCertFingerprint() != null) {
				byte[] tampered = msg.getCertFingerprint();
				tampered[0] ^= 0x5A;
                assertNotNull(msg.getIceUfrag());
                assertNotNull(msg.getIcePassword());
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

		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus.endpoint(alice.getId()))
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(loopbackConfig())
				.build();
			DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus.endpoint(bob.getId()))
					.userId(bob.getId())
					.deviceIdentity(bob)
					.config(loopbackConfig())
					.incomingHandler((from, offer) -> new DataChannelListener() {})
					.build()) {

			CompletionException ex = assertThrows(CompletionException.class,
					() -> aliceMgr.openChannel(bob.getId(), new DataChannelListener() {}).join());
            assertInstanceOf(ChannelException.class, ex.getCause());
			assertEquals(ChannelException.ErrorCode.AUTH_FAILED,
					((ChannelException) ex.getCause()).getCode());

			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void simultaneousOpenGlareResolvesToSingleConnectedChannel() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();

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

		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus.endpoint(alice.getId()))
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(loopbackConfig())
				.build();
			DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus.endpoint(bob.getId()))
					.userId(bob.getId())
					.deviceIdentity(bob)
					.config(loopbackConfig())
					.build()) {

			CompletableFuture<DataChannel> aliceFut = aliceMgr.openChannel(bob.getId(), new DataChannelListener() {});
			CompletableFuture<DataChannel> bobFut = bobMgr.openChannel(alice.getId(), new DataChannelListener() {
				@Override
				public void onStream(DataChannel channel, DataStream stream) {
					readAllStream(stream).thenAccept(bobGotStream::complete);
				}
			});

			DataChannel aliceCh = aliceFut.get(15, TimeUnit.SECONDS);
			DataChannel bobCh = bobFut.get(15, TimeUnit.SECONDS);

			assertTrue(aliceCh.isConnected());
			assertTrue(bobCh.isConnected());
			assertEquals(aliceCh.getSessionId(), bobCh.getSessionId(),
					"Both peers must converge on the same winning session ID after glare");
			assertTrue(aliceCh.isOfferer() != bobCh.isOfferer(),
					"Exactly one peer must remain offerer and the other switch to answerer");

			// Verify end-to-end data flows on the converged channel.
			DataStream s = aliceCh.openStream().get(5, TimeUnit.SECONDS);
			byte[] msg = "glare-converged".getBytes(StandardCharsets.UTF_8);
			await(s.end(Buffer.buffer(msg)), 5, TimeUnit.SECONDS);
			assertArrayEquals(msg, bobGotStream.get(5, TimeUnit.SECONDS));

			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void relayOnlyTurnUdpPathAndGracefulDeleteOnClose() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		InMemorySignalingBus bus = newBus();

		InetAddress localIp = localNonLoopbackIpv4();
		try (LocalTurnUdpServer turn = LocalTurnUdpServer.start(vertx, localIp, "boson-realm", "turnuser", "turnpass")) {
			IceServer turnServer = IceServer.turn(localIp.getHostAddress(), turn.getPort(),
					TransportType.UDP, "turnuser", "turnpass");

			// Alice is relay-only (no host candidates); Bob has a loopback host candidate.
			DataChannelConfig aliceRelayOnly = DataChannelConfig.builder()
					.connectTimeout(Duration.ofSeconds(15))
					.enableHostCandidates(false)
					.build();
			DataChannelConfig bobHostOnly = loopbackConfig();

			CompletableFuture<byte[]> bobGotPayload = new CompletableFuture<>();
			try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus.endpoint(alice.getId()))
					.userId(alice.getId())
					.deviceIdentity(alice)
					.iceServerProvider(IceServerProvider.of(List.of(turnServer)))
					.config(aliceRelayOnly)
					.build();
				DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus.endpoint(bob.getId()))
						.userId(bob.getId())
						.deviceIdentity(bob)
						.config(bobHostOnly)
						.incomingHandler((from, offer) -> new DataChannelListener() {
							@Override
							public void onStream(DataChannel channel, DataStream stream) {
								readAllStream(stream).thenAccept(bobGotPayload::complete);
							}
						})
						.build()) {

				DataChannel aliceCh = aliceMgr.openChannel(bob.getId(), new DataChannelListener() {})
						.get(15, TimeUnit.SECONDS);
				SelectedPair pair = aliceCh.getSelectedPair();
				assertNotNull(pair);
				assertEquals(CandidateType.RELAYED, pair.local().type(),
						"Relay-only offerer must connect via RELAYED TURN candidate");

				byte[] payload = "quic-over-turn-udp-relay".getBytes(StandardCharsets.UTF_8);
				DataStream stream = aliceCh.openStream().get(5, TimeUnit.SECONDS);
				await(stream.end(Buffer.buffer(payload)), 5, TimeUnit.SECONDS);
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
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		InMemorySignalingBus bus = newBus();

		DataChannelConfig tightConfig = DataChannelConfig.builder()
				.connectTimeout(Duration.ofSeconds(15))
				.initialMaxData(64 * 1024L)
				.initialMaxStreamData(16 * 1024L)
				.streamReadBufferBytes(16 * 1024)
				.bindAddresses(List.of(localNonLoopbackIpv4()))
				.build();

		CompletableFuture<DataChannel> bobChannelFuture = new CompletableFuture<>();
		AtomicInteger bobStreamsCompleted = new AtomicInteger();

		DataChannelListener bobListener = new DataChannelListener() {
			@Override
			public void onStateChanged(DataChannel channel, @NonNull ChannelState state) {
				if (state == ChannelState.CONNECTED) {
					bobChannelFuture.complete(channel);
				}
			}

			@Override
			public void onStream(DataChannel channel, DataStream stream) {
				readAllStream(stream).thenRun(bobStreamsCompleted::incrementAndGet);
			}
		};

		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus.endpoint(alice.getId()))
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(tightConfig)
				.build();
			DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus.endpoint(bob.getId()))
					.userId(bob.getId())
					.deviceIdentity(bob)
					.config(tightConfig)
					.incomingHandler((from, offer) -> bobListener)
					.build()) {

			DataChannel aliceCh = aliceMgr.openChannel(bob.getId(), new DataChannelListener() {}).get(15, TimeUnit.SECONDS);
			DataChannel bobCh = bobChannelFuture.get(15, TimeUnit.SECONDS);

			// 1. Write exceeding stream window with FIN queues pendingWrite; subsequent non-empty write
			//    MUST be rejected immediately, while a repeat empty end() is idempotent.
			DataStream s1 = aliceCh.openUnidirectionalStream().get(5, TimeUnit.SECONDS);
			byte[] big = new byte[48 * 1024];
			Future<Void> w1 = s1.end(Buffer.buffer(big));
			CompletionException afterFinEx = assertThrows(CompletionException.class,
					() -> s1.write(Buffer.buffer(new byte[]{1})).toCompletionStage().toCompletableFuture().join());
			assertInstanceOf(ChannelException.class, afterFinEx.getCause());
			assertEquals(ChannelException.ErrorCode.CLOSED, ((ChannelException) afterFinEx.getCause()).getCode());
			Future<Void> repeatEnd = s1.end();

			// 2. Re-entrant openStream() inside w1 completion callback (runs inline inside flushAllPendingWrites!)
			//    must NOT throw ConcurrentModificationException.
			CompletableFuture<DataStream> reentrantStreamFut = w1.toCompletionStage().toCompletableFuture()
					.thenCompose(v -> aliceCh.openUnidirectionalStream());
			DataStream s2 = reentrantStreamFut.get(10, TimeUnit.SECONDS);
			await(repeatEnd, 10, TimeUnit.SECONDS);

			// 3. Re-entrant close() inside s2 write completion callback must also succeed cleanly.
			CompletableFuture<Void> reentrantClose = s2.end(Buffer.buffer(new byte[32 * 1024]))
					.toCompletionStage().toCompletableFuture()
					.thenCompose(v -> {
						assertEquals(0, ContextualFuture.of(aliceCh.trackedStreamCount()).join(),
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
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		InMemorySignalingBus bus = newBus();

		CompletableFuture<Throwable> bobReadErr = new CompletableFuture<>();
		DataChannelListener bobListener = new DataChannelListener() {
			@Override
			public void onStream(DataChannel channel, DataStream stream) {
				stream.exceptionHandler(bobReadErr::complete);
				stream.handler(buf -> {});
			}
		};

		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus.endpoint(alice.getId()))
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(loopbackConfig())
				.build();
			DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus.endpoint(bob.getId()))
					.userId(bob.getId())
					.deviceIdentity(bob)
					.config(loopbackConfig())
					.incomingHandler((from, offer) -> bobListener)
					.build()) {

			DataChannel aliceCh = aliceMgr.openChannel(bob.getId(), new DataChannelListener() {}).get(15, TimeUnit.SECONDS);
			DataStream stream = aliceCh.openStream().get(5, TimeUnit.SECONDS);
			await(stream.write(Buffer.buffer("hello")), 5, TimeUnit.SECONDS);
			await(stream.reset(0x42L), 5, TimeUnit.SECONDS);

			Throwable remoteErr = bobReadErr.get(10, TimeUnit.SECONDS);
			assertNotNull(remoteErr);
			Throwable cause = remoteErr instanceof CompletionException ? remoteErr.getCause() : remoteErr;
            assertInstanceOf(ChannelException.class, cause, "Expected ChannelException, got " + cause);
			ChannelException ce = (ChannelException) cause;
			assertEquals(ChannelException.ErrorCode.STREAM_RESET, ce.getCode());
			assertEquals(0x42L, ce.getApplicationErrorCode());

			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void alpnMismatchRejectedInsteadOfOverwritingLocalAlpn() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		InMemorySignalingBus bus = newBus();

		DataChannelConfig aliceCfg = DataChannelConfig.builder()
				.connectTimeout(Duration.ofSeconds(10))
				.alpn("boson-rpc/1")
				.bindAddresses(List.of(localNonLoopbackIpv4()))
				.build();
		DataChannelConfig bobCfg = DataChannelConfig.builder()
				.connectTimeout(Duration.ofSeconds(10))
				.alpn("boson-media/1")
				.bindAddresses(List.of(localNonLoopbackIpv4()))
				.build();

		CompletableFuture<Throwable> bobCloseCause = new CompletableFuture<>();
		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus.endpoint(alice.getId()))
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(aliceCfg)
				.build();
			DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus.endpoint(bob.getId()))
					.userId(bob.getId())
					.deviceIdentity(bob)
					.config(bobCfg)
					.incomingHandler((from, offer) -> new DataChannelListener() {
						@Override
						public void onClosed(DataChannel channel, Throwable cause) {
							bobCloseCause.complete(cause);
						}
					})
					.build()) {

			CompletionException ex = assertThrows(CompletionException.class,
					() -> aliceMgr.openChannel(bob.getId(), new DataChannelListener() {}).join());
            assertInstanceOf(ChannelException.class, ex.getCause());
			Throwable bobErr = bobCloseCause.get(10, TimeUnit.SECONDS);
            assertInstanceOf(ChannelException.class, bobErr);
			assertEquals(ChannelException.ErrorCode.SIGNALING_ERROR, ((ChannelException) bobErr).getCode());

			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void nonZeroPeerAppCloseCodePreservedInOnClosedCause() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		InMemorySignalingBus bus = newBus();

		CompletableFuture<Throwable> bobClosedCause = new CompletableFuture<>();
		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus.endpoint(alice.getId()))
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(loopbackConfig())
				.build();
			DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus.endpoint(bob.getId()))
					.userId(bob.getId())
					.deviceIdentity(bob)
					.config(loopbackConfig())
					.incomingHandler((from, offer) -> new DataChannelListener() {
						@Override
						public void onClosed(DataChannel channel, Throwable cause) {
							bobClosedCause.complete(cause);
						}
					})
					.build()) {

			DataChannel aliceCh = aliceMgr.openChannel(bob.getId(), new DataChannelListener() {}).get(15, TimeUnit.SECONDS);
			aliceCh.close(0x2005L, "policy violation").get(5, TimeUnit.SECONDS);

			Throwable err = bobClosedCause.get(10, TimeUnit.SECONDS);
            assertInstanceOf(ChannelException.class, err, "Non-zero peer close must pass ChannelException cause");
			ChannelException ce = (ChannelException) err;
			assertEquals(ChannelException.ErrorCode.CLOSED, ce.getCode());
			assertEquals(0x2005L, ce.getApplicationErrorCode());

			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void incomingRejectionConnectTimeoutAndNonTrickleIce() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();

		// 1. Incoming offer rejected (incomingHandler returns null -> remote receives signaling CLOSE).
		InMemorySignalingBus rejectBus = newBus();
		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, rejectBus.endpoint(alice.getId()))
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(loopbackConfig())
				.build();
			DataChannelManager bobMgr = DataChannelManager.builder(vertx, rejectBus.endpoint(bob.getId()))
					.userId(bob.getId())
					.deviceIdentity(bob)
					.config(loopbackConfig())
					.incomingHandler((from, offer) -> null)
					.build()) {
			CompletionException ex = assertThrows(CompletionException.class,
					() -> aliceMgr.openChannel(bob.getId(), new DataChannelListener() {}).join());
            assertInstanceOf(ChannelException.class, ex.getCause());
			assertEquals(ChannelException.ErrorCode.CLOSED, ((ChannelException) ex.getCause()).getCode());
			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}

		// 2. Connect timeout when peer never answers.
		InMemorySignalingBus silentBus = newBus((from, msg) -> null);
		DataChannelConfig shortTimeout = DataChannelConfig.builder()
				.connectTimeout(Duration.ofMillis(400))
				.bindAddresses(List.of(localNonLoopbackIpv4()))
				.build();
		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, silentBus.endpoint(alice.getId()))
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(shortTimeout)
				.build()) {
			CompletionException ex = assertThrows(CompletionException.class,
					() -> aliceMgr.openChannel(bob.getId(), new DataChannelListener() {}).join());
            assertInstanceOf(ChannelException.class, ex.getCause());
			assertEquals(ChannelException.ErrorCode.TIMEOUT, ((ChannelException) ex.getCause()).getCode());
			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
		}

		// 3. Non-trickle ICE (trickleIce = false) connects and exchanges data cleanly.
		InMemorySignalingBus nonTrickleBus = newBus();
		DataChannelConfig nonTrickleCfg = DataChannelConfig.builder()
				.connectTimeout(Duration.ofSeconds(15))
				.trickleIce(false)
				.bindAddresses(List.of(localNonLoopbackIpv4()))
				.build();
		CompletableFuture<byte[]> bobGot = new CompletableFuture<>();
		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, nonTrickleBus.endpoint(alice.getId()))
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(nonTrickleCfg)
				.build();
			DataChannelManager bobMgr = DataChannelManager.builder(vertx, nonTrickleBus.endpoint(bob.getId()))
					.userId(bob.getId())
					.deviceIdentity(bob)
					.config(nonTrickleCfg)
					.incomingHandler((from, offer) -> new DataChannelListener() {
						@Override
						public void onStream(DataChannel channel, DataStream stream) {
							readAllStream(stream).thenAccept(bobGot::complete);
						}
					})
					.build()) {
			DataChannel aliceCh = aliceMgr.openChannel(bob.getId(), new DataChannelListener() {}).get(15, TimeUnit.SECONDS);
			DataStream s = aliceCh.openUnidirectionalStream().get(5, TimeUnit.SECONDS);
			byte[] payload = "non-trickle-ok".getBytes(StandardCharsets.UTF_8);
			await(s.end(Buffer.buffer(payload)), 5, TimeUnit.SECONDS);
			assertArrayEquals(payload, bobGot.get(10, TimeUnit.SECONDS));
			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void preWriteReadCanceledReadAndStreamCreditReservation() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		InMemorySignalingBus bus = newBus();

		// Bob allows only 1 concurrent peer-initiated bidirectional stream so we can verify credit reservation.
		DataChannelConfig bobCfg = DataChannelConfig.builder()
				.connectTimeout(Duration.ofSeconds(15))
				.maxBidiStreams(1L)
				.bindAddresses(List.of(localNonLoopbackIpv4()))
				.build();

		CompletableFuture<DataStream> bobStream1 = new CompletableFuture<>();
		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus.endpoint(alice.getId()))
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(loopbackConfig())
				.build();
			DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus.endpoint(bob.getId()))
					.userId(bob.getId())
					.deviceIdentity(bob)
					.config(bobCfg)
					.incomingHandler((from, offer) -> new DataChannelListener() {
						@Override
						public void onStream(DataChannel channel, DataStream stream) {
							bobStream1.complete(stream);
						}
					})
					.build()) {

			DataChannel aliceCh = aliceMgr.openChannel(bob.getId(), new DataChannelListener() {}).get(15, TimeUnit.SECONDS);

			// 1. Reserve stream credit immediately on openStream() before any write occurs.
			DataStream s1 = aliceCh.openStream().get(5, TimeUnit.SECONDS);
			CompletionException limitEx = assertThrows(CompletionException.class,
					() -> aliceCh.openStream().join());
            assertInstanceOf(ChannelException.class, limitEx.getCause());
			assertEquals(ChannelException.ErrorCode.QUIC_ERROR,
					((ChannelException) limitEx.getCause()).getCode());

			// 2. Attach handler/endHandler on s1 BEFORE its first write; must stay open instead of firing false EOF.
			byte[] req = "hello-pre-write".getBytes(StandardCharsets.UTF_8);
			byte[] reply1 = "reply-after-pre-write".getBytes(StandardCharsets.UTF_8);
			Buffer reply1Buf = Buffer.buffer();
			CompletableFuture<byte[]> preWriteReply = new CompletableFuture<>();
			AtomicBoolean prematureEnd = new AtomicBoolean();
			s1.endHandler(v -> prematureEnd.set(true))
					.handler(buf -> {
						reply1Buf.appendBuffer(buf);
						if (reply1Buf.length() >= reply1.length) {
							// 3. Detach handler before Bob sends reply2 + FIN; remaining data must buffer safely.
							s1.handler(null);
							preWriteReply.complete(reply1Buf.getBytes());
						}
					});
			assertFalse(prematureEnd.get(), "Pre-write handler must not observe premature EOF");

			await(s1.write(Buffer.buffer(req)), 5, TimeUnit.SECONDS);

			DataStream bobS1 = bobStream1.get(10, TimeUnit.SECONDS);
			Buffer bobReqBuf = Buffer.buffer();
			CompletableFuture<byte[]> bobGotReq = new CompletableFuture<>();
			bobS1.handler(buf -> {
				bobReqBuf.appendBuffer(buf);
				if (bobReqBuf.length() >= req.length) {
					bobGotReq.complete(bobReqBuf.getBytes());
				}
			});
			assertArrayEquals(req, bobGotReq.get(5, TimeUnit.SECONDS));

			await(bobS1.write(Buffer.buffer(reply1)), 5, TimeUnit.SECONDS);
			assertArrayEquals(reply1, preWriteReply.get(5, TimeUnit.SECONDS),
					"Pre-write handler must receive peer reply rather than premature EOF");
			assertFalse(prematureEnd.get(), "Stream must not fire endHandler before peer FIN");

			byte[] reply2 = "preserved-while-detached".getBytes(StandardCharsets.UTF_8);
			await(bobS1.end(Buffer.buffer(reply2)), 5, TimeUnit.SECONDS);

			byte[] gotReply2 = readAllStream(s1).get(5, TimeUnit.SECONDS);
			assertArrayEquals(reply2, gotReply2,
					"Detaching data handler with handler(null) must buffer incoming QUIC stream data until re-attached");

			await(s1.end(), 5, TimeUnit.SECONDS);
			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void serializesConcurrentOpensRetiresClosedOffersAndRejectsStaleOffers() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();

		List<SignalMessage> aliceToBobSignals = new CopyOnWriteArrayList<>();
		InMemorySignalingBus bus = newBus((from, msg) -> {
			if (from.equals(alice.getId())) {
				aliceToBobSignals.add(msg);
			}
			return msg;
		});

		AtomicInteger bobAcceptedCount = new AtomicInteger();
		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus.endpoint(alice.getId()))
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(loopbackConfig())
				.build();
			DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus.endpoint(bob.getId()))
					.userId(bob.getId())
					.deviceIdentity(bob)
					.config(DataChannelConfig.builder()
							.connectTimeout(Duration.ofSeconds(15))
							.maxOfferAge(Duration.ofSeconds(60))
							.bindAddresses(List.of(localNonLoopbackIpv4()))
							.build())
					.incomingHandler((from, offer) -> {
						bobAcceptedCount.incrementAndGet();
						return new DataChannelListener() {};
					})
					.build()) {

			// 1. Two simultaneous openChannel() calls to the same peer serialize cleanly and both connect.
			CompletableFuture<DataChannel> open1 = aliceMgr.openChannel(bob.getId(), new DataChannelListener() {});
			CompletableFuture<DataChannel> open2 = aliceMgr.openChannel(bob.getId(), new DataChannelListener() {});
			DataChannel ch1 = open1.get(20, TimeUnit.SECONDS);
			DataChannel ch2 = open2.get(20, TimeUnit.SECONDS);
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
			String staleSession = StringUtils.random(16);
			byte[] dummyFp = new byte[SignalMessage.FINGERPRINT_BYTES];
			Arrays.fill(dummyFp, (byte) 0x3C);
			SignalMessage staleOffer = SignalMessage.builder(SignalType.OFFER, staleSession)
					.iceCredentials("staleUfrag", "stalePassword12345678901")
					.certFingerprint(dummyFp)
					.tieBreaker(999L)
					.createdAt((System.currentTimeMillis() / 1000L) - 3600L)
					.build();
			bus.endpoint(alice.getId()).send(bob.getId(), staleOffer).get(5, TimeUnit.SECONDS);
			Thread.sleep(150);
			assertEquals(beforeStale, bobAcceptedCount.get(),
					"Stale OFFER older than maxOfferAge must be ignored");

			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void atomicIncomingOfferAdmissionDeduplicatesConcurrentDeliveries() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();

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

		try (DataChannelManager bobMgr = DataChannelManager.builder(vertx, manualSignaling)
				.userId(bob.getId())
				.deviceIdentity(bob)
				.config(loopbackConfig())
				.incomingHandler((from, offer) -> {
					handlerCalls.incrementAndGet();
					enteredHandler.countDown();
					try {
						releaseHandler.await(5, TimeUnit.SECONDS);
					} catch (InterruptedException e) {
						Thread.currentThread().interrupt();
					}
					return new DataChannelListener() {};
				})
				.build()) {

			String sessionId = StringUtils.random(16);
			byte[] fp = new byte[SignalMessage.FINGERPRINT_BYTES];
			Arrays.fill(fp, (byte) 0x22);
			SignalMessage offer = SignalMessage.builder(SignalType.OFFER, sessionId)
					.iceCredentials("dupUfrag", "dupPassword1234567890123")
					.certFingerprint(fp)
					.tieBreaker(555L)
					.createdAt(System.currentTimeMillis() / 1000L)
					.build();

			BiConsumer<Id, SignalMessage> bobSink = bobListeners.get(0);
			CompletableFuture<Void> t1 = CompletableFuture.runAsync(() -> bobSink.accept(alice.getId(), offer));
			assertTrue(enteredHandler.await(5, TimeUnit.SECONDS));

			// Second concurrent delivery of the exact same OFFER while t1 is still inside incomingHandler.
			CompletableFuture<Void> t2 = CompletableFuture.runAsync(() -> bobSink.accept(alice.getId(), offer));
			t2.get(5, TimeUnit.SECONDS);

			releaseHandler.countDown();
			t1.get(5, TimeUnit.SECONDS);
			awaitManagerContext(bobMgr);

			assertEquals(1, handlerCalls.get(),
					"Concurrent duplicate OFFERs for the same session must invoke incomingHandler only once");
			assertEquals(1, bobMgr.getActiveChannels().size(),
					"Exactly one DataChannel must be admitted for duplicate OFFER deliveries");

			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void pauseAndFetchPreserveBufferedPayloadAndControlDelivery() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		InMemorySignalingBus bus = newBus();

		CompletableFuture<DataChannel> bobChFut = new CompletableFuture<>();
		CompletableFuture<DataStream> bobStream = new CompletableFuture<>();
		CompletableFuture<DataStream> bobStream2 = new CompletableFuture<>();
		CompletableFuture<byte[]> pausedOnFinalChunk = new CompletableFuture<>();
		CompletableFuture<Void> stream2Ended = new CompletableFuture<>();
		AtomicReference<Throwable> stream2Error = new AtomicReference<>();
		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus.endpoint(alice.getId()))
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(loopbackConfig())
				.build();
			DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus.endpoint(bob.getId()))
					.userId(bob.getId())
					.deviceIdentity(bob)
					.config(loopbackConfig())
					.incomingHandler((from, offer) -> new DataChannelListener() {
						@Override
						public void onStream(DataChannel channel, DataStream stream) {
							if (!bobStream.isDone()) {
								bobChFut.complete(channel);
								// Pause immediately inside onStream so no chunks or FIN are delivered yet.
								stream.pause();
								bobStream.complete(stream);
							} else {
								// Pause synchronously inside dataHandler when the single chunk + FIN arrives.
								bobStream2.complete(stream);
								stream.exceptionHandler(stream2Error::set)
										.endHandler(v -> stream2Ended.complete(null))
										.handler(buf -> {
											stream.pause();
											pausedOnFinalChunk.complete(buf.getBytes());
										});
							}
						}
					})
					.build()) {

			DataChannel aliceCh = aliceMgr.openChannel(bob.getId(), new DataChannelListener() {}).get(15, TimeUnit.SECONDS);
			DataStream s = aliceCh.openUnidirectionalStream().get(5, TimeUnit.SECONDS);
			byte[] part1 = "first-chunk-".getBytes(StandardCharsets.UTF_8);
			await(s.write(Buffer.buffer(part1)), 5, TimeUnit.SECONDS);

			DataStream rx = bobStream.get(10, TimeUnit.SECONDS);
			assertFalse(rx.isWritable());
			assertTrue(rx.isReadable());
			assertThrows(IllegalStateException.class, () -> rx.setWriteQueueMaxSize(1024));
			assertThrows(IllegalStateException.class, () -> rx.drainHandler(v -> {}));
			CompletionException rxWriteEx = assertThrows(CompletionException.class,
					() -> rx.write(Buffer.buffer("nope")).toCompletionStage().toCompletableFuture().join());
			assertInstanceOf(ChannelException.class, rxWriteEx.getCause());

			Buffer received = Buffer.buffer();
			AtomicInteger deliveredChunks = new AtomicInteger();
			CompletableFuture<byte[]> firstChunkDelivered = new CompletableFuture<>();
			CompletableFuture<byte[]> secondChunkDelivered = new CompletableFuture<>();
			CompletableFuture<Void> ended = new CompletableFuture<>();
			rx.endHandler(v -> ended.complete(null))
					.handler(buf -> {
						received.appendBuffer(buf);
						int count = deliveredChunks.incrementAndGet();
						if (count == 1) {
							firstChunkDelivered.complete(buf.getBytes());
						} else if (count == 2) {
							secondChunkDelivered.complete(buf.getBytes());
						}
					});

			// While paused, nothing should be delivered even after the chunk reaches Bob.
			Thread.sleep(150);
			assertEquals(0, deliveredChunks.get(), "Paused stream must not deliver chunks before fetch/resume");
			assertFalse(ended.isDone());

			// fetch(1) delivers exactly one chunk and pauses again.
			rx.fetch(1);
			assertArrayEquals(part1, firstChunkDelivered.get(5, TimeUnit.SECONDS));
			assertEquals(1, deliveredChunks.get());

			// Send second chunk + FIN while demand is back to 0; must stay held until fetched/resumed.
			byte[] part2 = "second-chunk-fin".getBytes(StandardCharsets.UTF_8);
			await(s.end(Buffer.buffer(part2)), 5, TimeUnit.SECONDS);
			Thread.sleep(150);
			assertEquals(1, deliveredChunks.get(), "Stream must remain paused after fetch(1) demand is consumed");
			assertFalse(ended.isDone(), "endHandler must wait while stream is paused");

			// fetch(1) delivers part2 and exhausts demand back to 0; stream is already evicted once FIN
			// and buffer drain complete, while endHandler stays held until resumed.
			DataChannel bobCh = bobChFut.get(5, TimeUnit.SECONDS);
			rx.fetch(1);
			assertArrayEquals(part2, secondChunkDelivered.get(5, TimeUnit.SECONDS));
			Thread.sleep(100);
			assertFalse(ended.isDone(), "endHandler must wait while demand is 0");
			assertEquals(0, await(bobCh.trackedStreamCount(), 5, TimeUnit.SECONDS),
					"Completed receive-only stream must be evicted once FIN arrives and read buffer is empty");

			// resume() observes EOF and fires endHandler.
			rx.resume();
			ended.get(5, TimeUnit.SECONDS);
			byte[] expected = new byte[part1.length + part2.length];
			System.arraycopy(part1, 0, expected, 0, part1.length);
			System.arraycopy(part2, 0, expected, part1.length, part2.length);
			assertArrayEquals(expected, received.getBytes());

			// Pausing inside dataHandler on a single chunk + FIN must hold endHandler until resume(),
			// and closing the channel before resume() must not report CLOSED for that already-completed read.
			DataStream s2 = aliceCh.openUnidirectionalStream().get(5, TimeUnit.SECONDS);
			byte[] finalChunk = "pause-on-final-chunk-fin".getBytes(StandardCharsets.UTF_8);
			await(s2.end(Buffer.buffer(finalChunk)), 5, TimeUnit.SECONDS);
			assertArrayEquals(finalChunk, pausedOnFinalChunk.get(5, TimeUnit.SECONDS));
			Thread.sleep(100);
			assertFalse(stream2Ended.isDone(),
					"endHandler must not fire while paused inside dataHandler on the final chunk");
			assertEquals(0, await(bobCh.trackedStreamCount(), 5, TimeUnit.SECONDS));

			bobCh.close(0L, "done").get(5, TimeUnit.SECONDS);
			assertNull(stream2Error.get(),
					"Closing the channel must not report CLOSED for a stream whose read side already finished");
			bobStream2.get(5, TimeUnit.SECONDS).resume();
			stream2Ended.get(5, TimeUnit.SECONDS);

			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void finOnlyStreamEndsWithoutADataHandler() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		InMemorySignalingBus bus = newBus();
		// Disable keepalive so the idle connection cannot accidentally wake native reads before resume().
		DataChannelConfig noKeepaliveConfig = DataChannelConfig.builder()
				.connectTimeout(Duration.ofSeconds(15))
				.idleTimeout(Duration.ofSeconds(15))
				.keepaliveInterval(Duration.ZERO)
				.bindAddresses(List.of(localNonLoopbackIpv4()))
				.build();

		AtomicInteger streamIndex = new AtomicInteger();
		CompletableFuture<DataChannel> ended = new CompletableFuture<>();
		CompletableFuture<DataStream> pausedEndOnlyStream = new CompletableFuture<>();
		CompletableFuture<Void> pausedEndOnlyEnded = new CompletableFuture<>();
		CompletableFuture<byte[]> closeInHandlerPayload = new CompletableFuture<>();
		CompletableFuture<Void> closeInHandlerEnded = new CompletableFuture<>();
		AtomicReference<Throwable> closeInHandlerError = new AtomicReference<>();

		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus.endpoint(alice.getId()))
					.userId(alice.getId())
					.deviceIdentity(alice)
					.config(noKeepaliveConfig)
					.build();
				DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus.endpoint(bob.getId()))
						.userId(bob.getId())
						.deviceIdentity(bob)
						.config(noKeepaliveConfig)
						.incomingHandler((from, offer) -> new DataChannelListener() {
							@Override
							public void onStream(DataChannel channel, DataStream stream) {
								int idx = streamIndex.getAndIncrement();
								if (idx == 0) {
									stream.endHandler(v -> ended.complete(channel));
								} else if (idx == 1) {
									stream.pause();
									stream.endHandler(v -> pausedEndOnlyEnded.complete(null));
									pausedEndOnlyStream.complete(stream);
								} else {
									stream.exceptionHandler(closeInHandlerError::set)
											.endHandler(v -> closeInHandlerEnded.complete(null))
											.handler(buf -> {
												closeInHandlerPayload.complete(buf.getBytes());
												channel.close(0L, "done-in-final-callback");
											});
								}
							}
						})
						.build()) {
			DataChannel aliceCh = aliceMgr.openChannel(bob.getId(), new DataChannelListener() {}).get(15, TimeUnit.SECONDS);
			DataStream tx = aliceCh.openUnidirectionalStream().get(5, TimeUnit.SECONDS);
			await(tx.end(), 5, TimeUnit.SECONDS);
			DataChannel bobCh = ended.get(5, TimeUnit.SECONDS);
			assertEquals(0, await(bobCh.trackedStreamCount(), 5, TimeUnit.SECONDS));

			// Resuming a paused end-only stream on a genuinely idle connection (keepalive disabled)
			// must still read FIN and fire endHandler.
			DataStream tx2 = aliceCh.openUnidirectionalStream().get(5, TimeUnit.SECONDS);
			await(tx2.end(), 5, TimeUnit.SECONDS);
			DataStream rx2 = pausedEndOnlyStream.get(5, TimeUnit.SECONDS);
			Thread.sleep(150);
			assertFalse(pausedEndOnlyEnded.isDone(), "Paused end-only stream must hold FIN until resumed");
			rx2.resume();
			pausedEndOnlyEnded.get(2, TimeUnit.SECONDS);
			assertEquals(0, await(bobCh.trackedStreamCount(), 5, TimeUnit.SECONDS));

			// Resetting an already-completed receive-only stream must not stash a writeError for its absent
			// write direction and deliver it to a subsequently attached exceptionHandler.
			await(rx2.reset(0x7L), 5, TimeUnit.SECONDS);
			AtomicReference<Throwable> lateResetErr = new AtomicReference<>();
			rx2.exceptionHandler(lateResetErr::set);
			CountDownLatch flushed = new CountDownLatch(1);
			bobCh.runOnContext(() -> bobCh.deferOnContext(flushed::countDown));
			assertTrue(flushed.await(5, TimeUnit.SECONDS));
			assertNull(lateResetErr.get(),
					"Resetting a completed receive-only stream must not store an error for its absent write side");

			// Closing the channel inline from the final dataHandler callback (payload + FIN together)
			// must preserve clean EOF instead of replacing it with CLOSED.
			DataStream tx3 = aliceCh.openUnidirectionalStream().get(5, TimeUnit.SECONDS);
			byte[] msg = "close-inline-on-final-chunk".getBytes(StandardCharsets.UTF_8);
			await(tx3.end(Buffer.buffer(msg)), 5, TimeUnit.SECONDS);
			assertArrayEquals(msg, closeInHandlerPayload.get(5, TimeUnit.SECONDS));
			closeInHandlerEnded.get(5, TimeUnit.SECONDS);
			assertNull(closeInHandlerError.get(),
					"Inline channel close on final payload+FIN must not report CLOSED error");

			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void writeQueueBackpressureDrainHandlerAndCallerCancelIsolation() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		InMemorySignalingBus bus = newBus();

		DataChannelConfig tightConfig = DataChannelConfig.builder()
				.connectTimeout(Duration.ofSeconds(15))
				.initialMaxData(32 * 1024L)
				.initialMaxStreamData(16 * 1024L)
				.streamReadBufferBytes(16 * 1024)
				.bindAddresses(List.of(localNonLoopbackIpv4()))
				.build();

		CompletableFuture<DataChannel> bobChFut = new CompletableFuture<>();
		CompletableFuture<DataStream> bobStreamFut = new CompletableFuture<>();

		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus.endpoint(alice.getId()))
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(tightConfig)
				.build();
			DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus.endpoint(bob.getId()))
					.userId(bob.getId())
					.deviceIdentity(bob)
					.config(tightConfig)
					.incomingHandler((from, offer) -> new DataChannelListener() {
						@Override
						public void onStream(DataChannel channel, DataStream stream) {
							stream.pause();
							bobChFut.complete(channel);
							bobStreamFut.complete(stream);
						}
					})
					.build()) {

			DataChannel aliceCh = aliceMgr.openChannel(bob.getId(), new DataChannelListener() {}).get(15, TimeUnit.SECONDS);
			DataStream tx = aliceCh.openUnidirectionalStream().get(5, TimeUnit.SECONDS);
			tx.setWriteQueueMaxSize(16 * 1024);

			CompletableFuture<Void> drained = new CompletableFuture<>();
			tx.drainHandler(v -> drained.complete(null));

			// Push 64 KiB (4x the 16 KiB stream flow-control window) while Bob is paused so QUIC backpressure
			// keeps queuedWriteBytes above writeQueueMaxSize.
			int totalBytes = 64 * 1024;
			byte[] payload = new byte[totalBytes];
			new Random(424242L).nextBytes(payload);
			for (int off = 0; off < totalBytes; off += 16 * 1024) {
				Buffer chunk = Buffer.buffer(16 * 1024);
				chunk.appendBytes(payload, off, 16 * 1024);
				tx.write(chunk);
			}
			assertTrue(tx.writeQueueFull(), "writeQueueFull() must reflect backpressure immediately");

			DataChannel bobCh = bobChFut.get(10, TimeUnit.SECONDS);
			DataStream rx = bobStreamFut.get(10, TimeUnit.SECONDS);
			Thread.sleep(150);
			assertFalse(drained.isDone(), "drainHandler must not fire while peer is paused and QUIC window is full");

			// Resuming Bob drains QUIC receive window, unblocks Alice's pending writes, and fires drainHandler.
			CompletableFuture<byte[]> bobReceived = readAllStream(rx);
			rx.resume();
			drained.get(10, TimeUnit.SECONDS);
			assertFalse(tx.writeQueueFull(), "writeQueueFull() must clear once drainHandler fires");

			// Pipe may register only after the previous handler has already seen the queue drain.
			CompletableFuture<Void> lateDrain = new CompletableFuture<>();
			tx.drainHandler(v -> lateDrain.complete(null));
			lateDrain.get(5, TimeUnit.SECONDS);

			await(tx.end(), 5, TimeUnit.SECONDS);
			assertArrayEquals(payload, bobReceived.get(10, TimeUnit.SECONDS));

			// whenReady() completes with the connected channel; canceling one caller's whenClosed()
			// must not cancel another caller's whenClosed().
			assertSame(aliceCh, aliceCh.whenReady().get(5, TimeUnit.SECONDS));
			CompletableFuture<Void> canceledClose = aliceCh.whenClosed();
			CompletableFuture<Void> observedClose = aliceCh.whenClosed();
			assertTrue(canceledClose.cancel(true));
			assertFalse(observedClose.isDone(), "Canceling one whenClosed() must not affect other callers");

			aliceCh.close(0L, "done").get(5, TimeUnit.SECONDS);
			observedClose.get(5, TimeUnit.SECONDS);
			bobCh.whenClosed().get(5, TimeUnit.SECONDS);

			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void bidirectionalNetSocketTunnelPipesAcrossDataStream() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		InMemorySignalingBus bus = newBus();

		DataChannelConfig tightConfig = DataChannelConfig.builder()
				.connectTimeout(Duration.ofSeconds(15))
				.initialMaxData(128 * 1024L)
				.initialMaxStreamData(64 * 1024L)
				.streamReadBufferBytes(32 * 1024)
				.bindAddresses(List.of(localNonLoopbackIpv4()))
				.build();

		// Upstream echo TCP server on Bob's side.
		NetServer echoServer = vertx.createNetServer();
		echoServer.connectHandler(sock -> sock.pipeTo(sock));
		int echoPort = await(echoServer.listen(0, "127.0.0.1"), 5, TimeUnit.SECONDS).actualPort();

		NetClient bobUpstreamClient = vertx.createNetClient();
		NetServer aliceTunnelEntry = vertx.createNetServer();
		NetClient appClient = vertx.createNetClient();

		CompletableFuture<Void> bobInboundPipe = new CompletableFuture<>();
		CompletableFuture<Void> bobOutboundPipe = new CompletableFuture<>();
		CompletableFuture<Void> aliceInboundPipe = new CompletableFuture<>();
		CompletableFuture<Void> aliceOutboundPipe = new CompletableFuture<>();

		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus.endpoint(alice.getId()))
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(tightConfig)
				.build();
			DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus.endpoint(bob.getId()))
					.userId(bob.getId())
					.deviceIdentity(bob)
					.config(tightConfig)
					.incomingHandler((from, offer) -> new DataChannelListener() {
						@Override
						public void onStream(DataChannel channel, DataStream stream) {
							// Pause stream until the upstream NetSocket connects, then pipe both directions.
							stream.pause();
							stream.setWriteQueueMaxSize(32 * 1024);
							bobUpstreamClient.connect(echoPort, "127.0.0.1").onComplete(ar -> {
								if (ar.failed()) {
									stream.reset(1L);
									bobInboundPipe.completeExceptionally(ar.cause());
									bobOutboundPipe.completeExceptionally(ar.cause());
									return;
								}
								NetSocket backend = ar.result();
								backend.setWriteQueueMaxSize(32 * 1024);
								stream.pipeTo(backend).onComplete(r -> {
									if (r.succeeded()) {
										bobInboundPipe.complete(null);
									} else {
										bobInboundPipe.completeExceptionally(r.cause());
									}
								});
								backend.pipeTo(stream).onComplete(r -> {
									if (r.succeeded()) {
										bobOutboundPipe.complete(null);
									} else {
										bobOutboundPipe.completeExceptionally(r.cause());
									}
								});
								stream.resume();
							});
						}
					})
					.build()) {

			DataChannel aliceCh = aliceMgr.openChannel(bob.getId(), new DataChannelListener() {}).get(15, TimeUnit.SECONDS);

			// Local TCP tunnel entry on Alice's side: each TCP socket opens a DataStream and pipes bidirectionally.
			aliceTunnelEntry.connectHandler(frontend -> {
				frontend.pause();
				frontend.setWriteQueueMaxSize(32 * 1024);
				aliceCh.openStream().whenComplete((stream, err) -> {
					if (err != null) {
						frontend.close();
						aliceOutboundPipe.completeExceptionally(err);
						aliceInboundPipe.completeExceptionally(err);
						return;
					}
					stream.setWriteQueueMaxSize(32 * 1024);
					frontend.pipeTo(stream).onComplete(r -> {
						if (r.succeeded()) {
							aliceOutboundPipe.complete(null);
						} else {
							aliceOutboundPipe.completeExceptionally(r.cause());
						}
					});
					stream.pipeTo(frontend).onComplete(r -> {
						if (r.succeeded()) {
							aliceInboundPipe.complete(null);
						} else {
							aliceInboundPipe.completeExceptionally(r.cause());
						}
					});
					frontend.resume();
				});
			});
			int tunnelPort = await(aliceTunnelEntry.listen(0, "127.0.0.1"), 5, TimeUnit.SECONDS).actualPort();

			// Pump 1 MiB through the TCP -> DataStream -> DataStream -> TCP echo -> back tunnel
			// while reading concurrently on the same NetSocket.
			int totalBytes = 1024 * 1024;
			byte[] payload = new byte[totalBytes];
			new Random(987654321L).nextBytes(payload);
			byte[] expectedHash = sha256(payload);

			NetSocket clientSock = await(appClient.connect(tunnelPort, "127.0.0.1"), 5, TimeUnit.SECONDS);
			Buffer echoed = Buffer.buffer(totalBytes);
			CompletableFuture<byte[]> echoedHash = new CompletableFuture<>();
			clientSock.exceptionHandler(echoedHash::completeExceptionally);
			clientSock.handler(buf -> {
				echoed.appendBuffer(buf);
				if (echoed.length() >= totalBytes) {
					echoedHash.complete(sha256(echoed.getBytes()));
				}
			});

			int chunkSize = 16 * 1024;
			for (int off = 0; off < totalBytes; off += chunkSize) {
				int len = Math.min(chunkSize, totalBytes - off);
				Buffer chunk = Buffer.buffer(len);
				chunk.appendBytes(payload, off, len);
				await(clientSock.write(chunk), 15, TimeUnit.SECONDS);
			}

			assertArrayEquals(expectedHash, echoedHash.get(20, TimeUnit.SECONDS),
					"1 MiB full-duplex NetSocket <-> DataStream tunnel echo must preserve exact bytes");

			// Closing the client socket must propagate EOF cleanly across all 4 pipes.
			await(clientSock.end(), 5, TimeUnit.SECONDS);
			aliceOutboundPipe.get(10, TimeUnit.SECONDS);
			bobInboundPipe.get(10, TimeUnit.SECONDS);
			bobOutboundPipe.get(10, TimeUnit.SECONDS);
			aliceInboundPipe.get(10, TimeUnit.SECONDS);

			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		} finally {
			await(appClient.close(), 5, TimeUnit.SECONDS);
			await(aliceTunnelEntry.close(), 5, TimeUnit.SECONDS);
			await(bobUpstreamClient.close(), 5, TimeUnit.SECONDS);
			await(echoServer.close(), 5, TimeUnit.SECONDS);
		}
	}

	@Test
	void settlesCurrentOpenWhenNextQueuedOpenThrowsSynchronously() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		InMemorySignalingBus bus = newBus();

		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus.endpoint(alice.getId()))
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(loopbackConfig())
				.build();
			DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus.endpoint(bob.getId()))
					.userId(bob.getId())
					.deviceIdentity(bob)
					.config(loopbackConfig())
					.incomingHandler((from, offer) -> {
						// Destroy Alice's identity key before open1 finishes so open2 throws synchronously
						// inside ChannelCertificate.generate() when the queue advances.
						alice.destroy();
						return new DataChannelListener() {};
					})
					.build()) {

			CompletableFuture<DataChannel> open1 = aliceMgr.openChannel(bob.getId(), new DataChannelListener() {});
			CompletableFuture<DataChannel> open2 = aliceMgr.openChannel(bob.getId(), new DataChannelListener() {});

			// open1 MUST settle cleanly even though open2 throws synchronously during startup.
			DataChannel ch1 = open1.get(15, TimeUnit.SECONDS);
			assertEquals(ChannelState.CONNECTED, ch1.getState());

			// open2 MUST fail cleanly (never hang) and be dequeued.
			assertThrows(CompletionException.class, open2::join);

			aliceMgr.closeAll().get(5, TimeUnit.SECONDS);
			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void serializesInboundAndOutboundNegotiationsForSamePeer() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		List<SignalMessage> bobToAliceSignals = new CopyOnWriteArrayList<>();
		InMemorySignalingBus bus = newBus((from, msg) -> {
			if (from.equals(bob.getId())) {
				bobToAliceSignals.add(msg);
			}
			return msg;
		});

		AtomicReference<DataChannelManager> bobMgrRef = new AtomicReference<>();
		CompletableFuture<DataChannel> bobOutboundFuture = new CompletableFuture<>();
		AtomicInteger aliceIncomingCount = new AtomicInteger();

		try (DataChannelManager aliceMgr = DataChannelManager.builder(vertx, bus.endpoint(alice.getId()))
				.userId(alice.getId())
				.deviceIdentity(alice)
				.config(loopbackConfig())
				.incomingHandler((from, offer) -> {
					aliceIncomingCount.incrementAndGet();
					return new DataChannelListener() {};
				})
				.build();
			DataChannelManager bobMgr = DataChannelManager.builder(vertx, bus.endpoint(bob.getId()))
					.userId(bob.getId())
					.deviceIdentity(bob)
					.config(loopbackConfig())
					.incomingHandler((from, offer) -> {
						// Immediately call openChannel(alice.getId()) while Bob's inbound answerer handshake is pending.
						bobMgrRef.get().openChannel(alice.getId(), new DataChannelListener() {})
								.whenComplete((ch, err) -> {
									if (err != null) {
										bobOutboundFuture.completeExceptionally(err);
									} else {
										bobOutboundFuture.complete(ch);
									}
								});
						return new DataChannelListener() {};
					})
					.build()) {
			bobMgrRef.set(bobMgr);

			DataChannel aliceToBob = aliceMgr.openChannel(bob.getId(), new DataChannelListener() {}).get(15, TimeUnit.SECONDS);
			DataChannel bobToAlice = bobOutboundFuture.get(15, TimeUnit.SECONDS);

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
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();

		// 1. Verify disposeUnusedSilently() invokes no listener callbacks at all.
		AtomicInteger spuriousCallbacks = new AtomicInteger();
		String dummySid = StringUtils.random(16);
		DataChannel unused = new DataChannel(
				vertx, alice, bob.getId(), dummySid, true, 1L, loopbackConfig(),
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
				new DataChannelListener() {
					@Override
					public void onStateChanged(DataChannel channel, @NonNull ChannelState state) {
						spuriousCallbacks.incrementAndGet();
					}

					@Override
					public void onClosed(DataChannel channel, Throwable cause) {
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
							l.accept(alice.getId(), decoded);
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
							l.accept(bob.getId(), decoded);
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

			// Two separate Alice managers sharing alice.getId() simulate a remote peer sending two
			// distinct OFFERs concurrently without serializing them.
			try (DataChannelManager aliceMgr1 = DataChannelManager.builder(vertx, aliceEndpoint)
					.userId(alice.getId())
					.deviceIdentity(alice)
					.config(loopbackConfig())
					.build();
				DataChannelManager aliceMgr2 = DataChannelManager.builder(vertx, aliceEndpoint)
						.userId(alice.getId())
						.deviceIdentity(alice)
						.config(loopbackConfig())
						.build();
				DataChannelManager bobMgr = DataChannelManager.builder(vertx, bobEndpoint)
						.userId(bob.getId())
						.deviceIdentity(bob)
						.config(loopbackConfig())
						.incomingHandler((from, offer) -> new DataChannelListener() {
							@Override
							public void onStateChanged(DataChannel channel, @NonNull ChannelState state) {
								if (state == ChannelState.CONNECTED) {
									bobConnectedCount.incrementAndGet();
								}
							}
						})
						.build()) {

				CompletableFuture<DataChannel> ch1Fut = aliceMgr1.openChannel(bob.getId(), new DataChannelListener() {});
				CompletableFuture<DataChannel> ch2Fut = aliceMgr2.openChannel(bob.getId(), new DataChannelListener() {});

				DataChannel ch1 = ch1Fut.get(20, TimeUnit.SECONDS);
				DataChannel ch2 = ch2Fut.get(20, TimeUnit.SECONDS);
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
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();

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

		String sid1 = StringUtils.random(16);
		String sid2 = StringUtils.random(16);
		byte[] fp = new byte[SignalMessage.FINGERPRINT_BYTES];
		Arrays.fill(fp, (byte) 0x44);

		CountDownLatch offer2InHandler = new CountDownLatch(1);
		AtomicInteger offer2ClosedCallbacks = new AtomicInteger();
		AtomicReference<DataChannelManager> bobMgrRef = new AtomicReference<>();
		AtomicReference<CompletableFuture<DataChannel>> bobOutboundRef = new AtomicReference<>();

		try (DataChannelManager bobMgr = DataChannelManager.builder(vertx, manualSig)
				.userId(bob.getId())
				.deviceIdentity(bob)
				.config(loopbackConfig())
				.incomingHandler((from, offer) -> {
					if (Objects.equals(sid2, offer.getSessionId())) {
						// Deliver CLOSE(sid2) re-entrantly and queue an outbound open while offer2 is admitting.
						bobSinks.get(0).accept(alice.getId(),
								SignalMessage.builder(SignalType.CLOSE, sid2).reasonCode(0).build());
						bobOutboundRef.set(bobMgrRef.get().openChannel(alice.getId(), new DataChannelListener() {}));
						offer2InHandler.countDown();
						return new DataChannelListener() {
							@Override
							public void onClosed(DataChannel channel, Throwable cause) {
								offer2ClosedCallbacks.incrementAndGet();
							}
						};
					}
					return new DataChannelListener() {};
				})
				.build()) {
			bobMgrRef.set(bobMgr);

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
			sink.accept(alice.getId(), offer1);
			awaitManagerContext(bobMgr);
			assertEquals(1, bobMgr.getActiveChannels().size());
			sink.accept(alice.getId(), offer2);
			awaitManagerContext(bobMgr);

			sink.accept(alice.getId(), SignalMessage.builder(SignalType.CLOSE, sid1).reasonCode(0).build());
			assertTrue(offer2InHandler.await(5, TimeUnit.SECONDS), "offer2 must be promoted when offer1 closes");

			// offer2 must have been canceled without creating a channel, and bobOutbound must start promptly.
			assertTrue(bobSentOutboundOffer.await(5, TimeUnit.SECONDS),
					"Queued outbound open must start once canceled promoted offer releases reservation");
			assertEquals(0, offer2ClosedCallbacks.get(), "Canceled promoted offer must not start an answerer");

			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
			assertThrows(CompletionException.class, () -> bobOutboundRef.get().join());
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

		try (DataChannelManager bobMgr = DataChannelManager.builder(vertx, throwingRejectSig)
				.userId(bob.getId())
				.deviceIdentity(bob)
				.config(loopbackConfig())
				.incomingHandler((from, offer) -> null)
				.build()) {
			String sid3 = StringUtils.random(16);
			SignalMessage offer3 = SignalMessage.builder(SignalType.OFFER, sid3)
					.iceCredentials("ufrag3", "password3333333333333333")
					.certFingerprint(fp)
					.tieBreaker(30L)
					.createdAt(System.currentTimeMillis() / 1000L)
					.build();

			// Rejection send throws synchronously, yet inbound reservation must be released.
			rejectSinks.get(0).accept(alice.getId(), offer3);
			awaitManagerContext(bobMgr);

			CompletableFuture<DataChannel> outbound = bobMgr.openChannel(alice.getId(), new DataChannelListener() {});
			assertTrue(outboundStartedAfterRejectThrow.await(5, TimeUnit.SECONDS),
					"openChannel() must not stall after rejection signaling.send() throws synchronously");

			bobMgr.closeAll().get(5, TimeUnit.SECONDS);
			assertThrows(CompletionException.class, outbound::join);
		}
	}

	@Test
	void queuedOfferRetainsRefreshedOfferSnapshotsAndSurvivesEnqueuePromotionRace() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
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

		String sid1 = StringUtils.random(16);
		String sid2 = StringUtils.random(16);
		CompletableFuture<SignalMessage> promotedOffer2 = new CompletableFuture<>();

		try (DataChannelManager bobMgr = DataChannelManager.builder(vertx, manualSig)
				.userId(bob.getId())
				.deviceIdentity(bob)
				.config(loopbackConfig())
				.incomingHandler((from, offer) -> {
					if (Objects.equals(sid2, offer.getSessionId())) {
						promotedOffer2.complete(offer);
					}
					return new DataChannelListener() {};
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

			sink.accept(alice.getId(), offer1);
			sink.accept(alice.getId(), offer2Initial);
			sink.accept(alice.getId(), offer2Refreshed);
			sink.accept(alice.getId(), SignalMessage.builder(SignalType.CLOSE, sid1).reasonCode(0).build());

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
			String sidA = StringUtils.random(16);
			String sidB = StringUtils.random(16);
			CompletableFuture<Boolean> sawB = new CompletableFuture<>();
			raceSinks.clear();

			try (DataChannelManager bobMgr = DataChannelManager.builder(vertx, raceSig)
					.userId(bob.getId())
					.deviceIdentity(bob)
					.config(loopbackConfig())
					.incomingHandler((from, offer) -> {
						if (Objects.equals(sidB, offer.getSessionId())) {
							sawB.complete(true);
						}
						return new DataChannelListener() {};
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

				sink.accept(alice.getId(), offerA);
				CountDownLatch go = new CountDownLatch(1);
				CompletableFuture<Void> tCloseA = CompletableFuture.runAsync(() -> {
					try {
						go.await(5, TimeUnit.SECONDS);
					} catch (InterruptedException e) {
						Thread.currentThread().interrupt();
					}
					sink.accept(alice.getId(), SignalMessage.builder(SignalType.CLOSE, sidA).reasonCode(0).build());
				});
				CompletableFuture<Void> tOfferB = CompletableFuture.runAsync(() -> {
					try {
						go.await(5, TimeUnit.SECONDS);
					} catch (InterruptedException e) {
						Thread.currentThread().interrupt();
					}
					sink.accept(alice.getId(), offerB);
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
			String sidA = StringUtils.random(16);
			String sidB = StringUtils.random(16);
			CompletableFuture<SignalMessage> admittedB = new CompletableFuture<>();
			raceSinks.clear();

			try (DataChannelManager bobMgr = DataChannelManager.builder(vertx, raceSig)
					.userId(bob.getId())
					.deviceIdentity(bob)
					.config(loopbackConfig())
					.incomingHandler((from, offer) -> {
						if (Objects.equals(sidB, offer.getSessionId())) {
							admittedB.complete(offer);
						}
						return new DataChannelListener() {};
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

				sink.accept(alice.getId(), offerA);
				sink.accept(alice.getId(), offerBEmpty);
				sink.accept(alice.getId(), candsB);

				CountDownLatch go = new CountDownLatch(1);
				CompletableFuture<Void> tCloseA = CompletableFuture.runAsync(() -> {
					try {
						go.await(5, TimeUnit.SECONDS);
					} catch (InterruptedException e) {
						Thread.currentThread().interrupt();
					}
					sink.accept(alice.getId(), SignalMessage.builder(SignalType.CLOSE, sidA).reasonCode(0).build());
				});
				CompletableFuture<Void> tRetransmitB = CompletableFuture.runAsync(() -> {
					try {
						go.await(5, TimeUnit.SECONDS);
					} catch (InterruptedException e) {
						Thread.currentThread().interrupt();
					}
					sink.accept(alice.getId(), offerBEmpty);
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

	@Test
	void sessionIdsAreUniqueAndIceServerShortcutWiresAndClosesOwnedProvider() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		SignalingChannel noopSig = new SignalingChannel() {
			@Override
			public CompletableFuture<Void> send(Id remotePeerId, SignalMessage message) {
				return CompletableFuture.completedFuture(null);
			}

			@Override
			public AutoCloseable onMessage(BiConsumer<Id, SignalMessage> listener) {
				return () -> {};
			}
		};

		try (DataChannelManager mgr = DataChannelManager.builder(vertx, noopSig)
				.userId(alice.getId())
				.deviceIdentity(alice)
				.iceServer(Id.random(), "http://127.0.0.1:1/turn")
				.build()) {
			java.util.Set<String> ids = new java.util.HashSet<>();
			for (int i = 0; i < 100; i++) {
				String sid = mgr.newSessionId();
				assertTrue(sid.length() >= SignalMessage.MIN_SESSION_ID_LENGTH
						&& sid.length() <= SignalMessage.MAX_SESSION_ID_LENGTH);
				assertTrue(ids.add(sid), "Duplicate session ID generated: " + sid);
			}
			mgr.closeAll().get(5, TimeUnit.SECONDS);
		}
	}

	// ---- Test helpers ---------------------------------------------------------------------------

	private static void awaitManagerContext(DataChannelManager manager) throws InterruptedException {
		CountDownLatch drained = new CountDownLatch(1);
		manager.runOnContext(drained::countDown);
		assertTrue(drained.await(5, TimeUnit.SECONDS), "Timed out waiting for DataChannelManager context");
	}

	private static CompletableFuture<byte[]> readAllStream(DataStream stream) {
		Buffer out = Buffer.buffer();
		CompletableFuture<byte[]> result = new CompletableFuture<>();
		stream.exceptionHandler(result::completeExceptionally)
				.endHandler(v -> result.complete(out.getBytes()))
				.handler(out::appendBuffer);
		return result;
	}

	private static <T> T await(Future<T> future, long timeout, TimeUnit unit) throws Exception {
		return future.toCompletionStage().toCompletableFuture().get(timeout, unit);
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
