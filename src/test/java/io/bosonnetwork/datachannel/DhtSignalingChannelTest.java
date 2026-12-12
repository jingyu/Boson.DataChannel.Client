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

import java.lang.reflect.Proxy;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;

import io.vertx.core.Vertx;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import io.bosonnetwork.AnnounceResult;
import io.bosonnetwork.Id;
import io.bosonnetwork.Node;
import io.bosonnetwork.Subscription;
import io.bosonnetwork.SubscriptionListener;
import io.bosonnetwork.Value;
import io.bosonnetwork.crypto.CryptoException;
import io.bosonnetwork.crypto.CryptoIdentity;
import io.bosonnetwork.ice.CandidateType;
import io.bosonnetwork.ice.TransportType;
import io.bosonnetwork.utils.StringUtils;

import static org.junit.jupiter.api.Assertions.*;

class DhtSignalingChannelTest {
	private Vertx vertx;

	@BeforeEach
	void setUp() {
		vertx = Vertx.vertx();
	}

	@AfterEach
	void tearDown() throws Exception {
		vertx.close().toCompletionStage().toCompletableFuture().get(5, TimeUnit.SECONDS);
	}

	private static void awaitContext(DhtSignalingChannel channel) throws InterruptedException {
		CountDownLatch drained = new CountDownLatch(1);
		channel.runOnContext(drained::countDown);
		assertTrue(drained.await(5, TimeUnit.SECONDS), "Timed out waiting for DhtSignalingChannel context");
	}

	private static byte[] fillBytes(int len, int seed) {
		byte[] out = new byte[len];
		for (int i = 0; i < len; i++) {
			out[i] = (byte) ((seed + i * 17) & 0xFF);
		}
		return out;
	}

	@Test
	void seedsSequenceFromExistingDhtValueAfterRestartAndMergesSnapshots() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		FakeDhtNode dht = new FakeDhtNode(vertx);

		// Pre-populate Alice -> Bob slot with sequence number 7 as if from a previous process run.
		var aliceToBobSlot = new CryptoIdentity(
				DhtSignalingChannel.deriveSlotKeyPair(alice, bob.getId(), alice.getId(), bob.getId()));
		String prevSession = StringUtils.random(16);
		SignalMessage prevClose = SignalMessage.builder(SignalType.CLOSE, prevSession).reasonCode(0).build();
		Value prior = Value.encryptedBuilder()
				.identity(aliceToBobSlot)
				.recipient(bob.getId())
				.sequenceNumber(7)
				.data(SignalCodec.encode(prevClose))
				.build();
		dht.stored.put(prior.getId(), prior);

		String sessionId = StringUtils.random(16);
		byte[] fp = fillBytes(32, 3);
		SignalCandidate hostCand = new SignalCandidate(1, CandidateType.HOST, TransportType.UDP, 2130706431L,
				new InetSocketAddress(InetAddress.getByName("192.0.2.10"), 5000));
		SignalCandidate srflxCand = new SignalCandidate(1, CandidateType.SERVER_REFLEXIVE, TransportType.UDP,
				1694498815L, new InetSocketAddress(InetAddress.getByName("203.0.113.10"), 6000));

		try (DhtSignalingChannel ch = new DhtSignalingChannel(
				vertx, dht.asNode(), alice, () -> DhtSignalingChannel.SEQUENCE_EPOCH_SECONDS + 3L)) {
			SignalMessage offer = SignalMessage.builder(SignalType.OFFER, sessionId)
					.iceCredentials("ufragA", "passwordAAAAAAAAAAAAAAAA")
					.certFingerprint(fp)
					.addCandidate(hostCand)
					.tieBreaker(12345L)
					.build();
			ch.send(bob.getId(), offer).get(5, TimeUnit.SECONDS);

			Value storedOffer = dht.stored.get(aliceToBobSlot.getId());
			assertNotNull(storedOffer);
			assertEquals(8, storedOffer.getSequenceNumber(), "Must resume strictly above prior DHT sequence 7");
			SignalMessage decodedOffer = SignalCodec.decode(storedOffer.decryptData(bob));
			assertEquals(SignalType.OFFER, decodedOffer.getType());
			assertEquals(1, decodedOffer.getCandidates().size());

			// Send trickled CANDIDATES; snapshot must coalesce OFFER credentials + both candidates at seq 9.
			SignalMessage trickle = SignalMessage.builder(SignalType.CANDIDATES, sessionId)
					.addCandidate(srflxCand)
					.endOfCandidates(true)
					.build();
			ch.send(bob.getId(), trickle).get(5, TimeUnit.SECONDS);

			Value storedMerged = dht.stored.get(aliceToBobSlot.getId());
			assertEquals(9, storedMerged.getSequenceNumber());
			SignalMessage decodedMerged = SignalCodec.decode(storedMerged.decryptData(bob));
			assertEquals(SignalType.OFFER, decodedMerged.getType());
			assertEquals("ufragA", decodedMerged.getIceUfrag());
			assertArrayEquals(fp, decodedMerged.getCertFingerprint());
			assertEquals(2, decodedMerged.getCandidates().size());
			assertTrue(decodedMerged.isEndOfCandidates());

			// CLOSE clears snapshot state at seq 10.
			SignalMessage close = SignalMessage.builder(SignalType.CLOSE, sessionId).reasonCode(7).build();
			ch.send(bob.getId(), close).get(5, TimeUnit.SECONDS);
			Value storedClose = dht.stored.get(aliceToBobSlot.getId());
			assertEquals(10, storedClose.getSequenceNumber());
			SignalMessage decodedClose = SignalCodec.decode(storedClose.decryptData(bob));
			assertEquals(SignalType.CLOSE, decodedClose.getType());
			assertEquals(7, decodedClose.getReasonCode());
		}
	}

	@Test
	void chainsSubscribeBeforeStoringOfferAndDeduplicatesConcurrentSubscribes() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		FakeDhtNode dht = new FakeDhtNode(vertx);
		CompletableFuture<Void> releaseSubscribe = new CompletableFuture<>();
		dht.subscribeGate = releaseSubscribe;

		try (DhtSignalingChannel ch = new DhtSignalingChannel(
				vertx, dht.asNode(), alice, () -> DhtSignalingChannel.SEQUENCE_EPOCH_SECONDS + 3L)) {
			// Two concurrent subscribePeer calls must coalesce into one node.subscribeValue call.
			CompletableFuture<Void> sub1 = ch.subscribePeer(bob.getId());
			CompletableFuture<Void> sub2 = ch.subscribePeer(bob.getId());
			awaitContext(ch);
			assertEquals(1, dht.subscribeCalls.get());

			SignalMessage offer = SignalMessage.builder(SignalType.OFFER, StringUtils.random(16))
					.iceCredentials("ufragA", "passwordAAAAAAAAAAAAAAAA")
					.certFingerprint(fillBytes(32, 5))
					.tieBreaker(99L)
					.build();
			CompletableFuture<Void> sendFut = ch.send(bob.getId(), offer);
			awaitContext(ch);

			// Offer MUST NOT be stored until subscribePeer completes.
			assertEquals(0, dht.storeCalls.get(), "OFFER must wait for return-slot subscription before storeValue");
			assertFalse(sendFut.isDone());

			releaseSubscribe.complete(null);
			sub1.get(5, TimeUnit.SECONDS);
			sub2.get(5, TimeUnit.SECONDS);
			sendFut.get(5, TimeUnit.SECONDS);

			assertEquals(1, dht.subscribeCalls.get());
			assertEquals(1, dht.storeCalls.get());
		}
	}

	@Test
	void filtersStaleAndDuplicateInboundSnapshotsAndCancelsOnClose() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		FakeDhtNode dht = new FakeDhtNode(vertx);

		var bobToAliceSlot = new CryptoIdentity(
				DhtSignalingChannel.deriveSlotKeyPair(bob, alice.getId(), bob.getId(), alice.getId()));

		List<SignalMessage> received = new CopyOnWriteArrayList<>();
		DhtSignalingChannel ch = new DhtSignalingChannel(dht.asNode(), alice);
		AutoCloseable reg = ch.onMessage((from, msg) -> {
			assertEquals(bob.getId(), from);
			received.add(msg);
		});
		ch.subscribePeer(bob.getId()).get(5, TimeUnit.SECONDS);

		SignalMessage m5 = SignalMessage.builder(SignalType.CLOSE, StringUtils.random(16)).reasonCode(5).build();
		SignalMessage m3 = SignalMessage.builder(SignalType.CLOSE, StringUtils.random(16)).reasonCode(3).build();
		SignalMessage m6 = SignalMessage.builder(SignalType.CLOSE, StringUtils.random(16)).reasonCode(6).build();

		dht.deliverRaw(bobToAliceSlot.getId(), encryptedValue(bobToAliceSlot, alice.getId(), 5, m5));
		dht.deliverRaw(bobToAliceSlot.getId(), encryptedValue(bobToAliceSlot, alice.getId(), 5, m5)); // duplicate
		dht.deliverRaw(bobToAliceSlot.getId(), encryptedValue(bobToAliceSlot, alice.getId(), 3, m3)); // stale
		dht.deliverRaw(bobToAliceSlot.getId(), encryptedValue(bobToAliceSlot, alice.getId(), 6, m6)); // newer
		awaitContext(ch);

		assertEquals(2, received.size());
		assertEquals(5, received.get(0).getReasonCode());
		assertEquals(6, received.get(1).getReasonCode());

		reg.close();
		ch.close();
		awaitContext(ch);
		assertTrue(dht.lastCancelled.get(), "close() must cancel active DHT subscriptions");

		CompletionException ex = assertThrows(CompletionException.class,
				() -> ch.send(bob.getId(), m6).join());
        assertInstanceOf(ChannelException.class, ex.getCause());
		assertEquals(ChannelException.ErrorCode.CLOSED, ((ChannelException) ex.getCause()).getCode());
	}

	@Test
	void closeSettlesPendingSubscribeAndCancelsLateDhtHandle() throws Exception {
		var alice = new CryptoIdentity();
		var bob = new CryptoIdentity();
		var dht = new FakeDhtNode(vertx);
		var releaseSubscribe = new CompletableFuture<Void>();
		dht.subscribeGate = releaseSubscribe;

		try (var channel = new DhtSignalingChannel(dht.asNode(), alice)) {
			var pending = channel.subscribePeer(bob.getId());
			awaitContext(channel);
			assertFalse(pending.isDone());

			channel.close();
			awaitContext(channel);
			assertTrue(pending.isCompletedExceptionally());

			releaseSubscribe.complete(null);
			awaitContext(channel);
			assertTrue(dht.lastCancelled.get());
			assertTrue(dht.listeners.isEmpty());
		}
	}

	@Test
	void budgetTrimmingPreservesTurnRelayedAndSrflxCandidatesOverExcessHosts() throws Exception {
		String sessionId = StringUtils.random(16);
		byte[] fp = fillBytes(32, 21);

		List<SignalCandidate> candidates = new ArrayList<>();
		for (int i = 0; i < 45; i++) {
			candidates.add(new SignalCandidate(1, CandidateType.HOST, TransportType.UDP, 2100000000L - i,
					new InetSocketAddress(InetAddress.getByName("2001:db8::" + (i + 1)), 10000 + i)));
		}
		SignalCandidate srflx = new SignalCandidate(1, CandidateType.SERVER_REFLEXIVE, TransportType.UDP,
				1694498815L, new InetSocketAddress(InetAddress.getByName("203.0.113.50"), 40000));
		SignalCandidate relayed = new SignalCandidate(1, CandidateType.RELAYED, TransportType.UDP,
				16777215L, new InetSocketAddress(InetAddress.getByName("198.51.100.50"), 50000));
		candidates.add(srflx);
		candidates.add(relayed);

		SignalMessage hugeOffer = SignalMessage.builder(SignalType.OFFER, sessionId)
				.iceCredentials("ufrag1234", "password1234567890123456")
				.certFingerprint(fp)
				.candidates(candidates)
				.endOfCandidates(true)
				.build();

		byte[] encoded = DhtSignalingChannel.encodeFittingBudget(hugeOffer);
		SignalMessage decoded = SignalCodec.decode(encoded);
		assertTrue(decoded.getCandidates().contains(relayed),
				"Budget trimming must preserve RELAYED TURN fallback over excess HOST candidates");
		assertTrue(decoded.getCandidates().contains(srflx),
				"Budget trimming must preserve SERVER_REFLEXIVE fallback over excess HOST candidates");
		assertTrue(decoded.getCandidates().size() < candidates.size());
	}

	@Test
	void failsSendWhenDhtStoreReturnsNoTargets() {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		FakeDhtNode dht = new FakeDhtNode(vertx);
		dht.nextAnnounceResult = AnnounceResult.of(List.of()); // NO_TARGETS

		try (DhtSignalingChannel ch = new DhtSignalingChannel(
				vertx, dht.asNode(), alice, () -> DhtSignalingChannel.SEQUENCE_EPOCH_SECONDS + 3L)) {
			SignalMessage offer = SignalMessage.builder(SignalType.OFFER, StringUtils.random(16))
					.iceCredentials("ufragA", "passwordAAAAAAAAAAAAAAAA")
					.certFingerprint(fillBytes(32, 31))
					.tieBreaker(42L)
					.build();
			CompletionException ex = assertThrows(CompletionException.class,
					() -> ch.send(bob.getId(), offer).join());
            assertInstanceOf(ChannelException.class, ex.getCause());
			assertEquals(ChannelException.ErrorCode.SIGNALING_ERROR,
					((ChannelException) ex.getCause()).getCode());

			// Encoding failures inside send() must also surface as a failed future, not a synchronous throw.
			SignalMessage invalidOffer = SignalMessage.builder(SignalType.OFFER, StringUtils.random(16))
					.iceCredentials("ufragA", "passwordAAAAAAAAAAAAAAAA")
					.certFingerprint(fillBytes(32, 33))
					.tieBreaker(-1L)
					.build();
			CompletableFuture<Void> encodeFailed = ch.send(bob.getId(), invalidOffer);
			CompletionException encodeEx = assertThrows(CompletionException.class, encodeFailed::join);
            assertInstanceOf(ChannelException.class, encodeEx.getCause());
			assertEquals(ChannelException.ErrorCode.SIGNALING_ERROR,
					((ChannelException) encodeEx.getCause()).getCode());
		}
	}

	@Test
	void destroyedIdentityFailsSendThroughItsFuture() {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		FakeDhtNode dht = new FakeDhtNode(vertx);
		SignalMessage close = SignalMessage.builder(SignalType.CLOSE, StringUtils.random(16)).build();

		try (DhtSignalingChannel ch = new DhtSignalingChannel(dht.asNode(), alice)) {
			alice.destroy();
			CompletableFuture<Void> result = ch.send(bob.getId(), close);
			CompletionException failure = assertThrows(CompletionException.class, result::join);
            assertInstanceOf(ChannelException.class, failure.getCause());
			ChannelException cause = (ChannelException) failure.getCause();
			assertEquals(ChannelException.ErrorCode.SIGNALING_ERROR, cause.getCode());
            assertInstanceOf(IllegalStateException.class, cause.getCause());
			assertEquals(0, dht.storeCalls.get());
		}
	}

	@Test
	void allowsSubscribeRetryAfterSynchronousFailure() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		FakeDhtNode dht = new FakeDhtNode(vertx);
		dht.subscribeFailure = () -> new IllegalStateException("DHT node is not running");

		try (DhtSignalingChannel ch = new DhtSignalingChannel(
				vertx, dht.asNode(), alice, () -> DhtSignalingChannel.SEQUENCE_EPOCH_SECONDS + 3L)) {
			CompletionException ex = assertThrows(CompletionException.class,
					() -> ch.subscribePeer(bob.getId()).join());
            assertInstanceOf(IllegalStateException.class, ex.getCause());

			// Subsequent retry must invoke node.subscribeValue again instead of returning a wedged future.
			dht.subscribeFailure = null;
			ch.subscribePeer(bob.getId()).get(5, TimeUnit.SECONDS);
			assertEquals(2, dht.subscribeCalls.get());
		}
	}

	@Test
	void allowsSubscribeRetryAfterNodeCancellation() throws Exception {
		var alice = new CryptoIdentity();
		var bob = new CryptoIdentity();
		var dht = new FakeDhtNode(vertx);

		try (var channel = new DhtSignalingChannel(dht.asNode(), alice)) {
			dht.subscribeFailure = () -> new CancellationException("DHT subscription cancelled");
			CompletableFuture<Void> canceled = channel.subscribePeer(bob.getId());
			assertThrows(CancellationException.class, canceled::join);
			assertTrue(canceled.isCancelled());

			var canceled2 = channel.subscribePeer(bob.getId());
			assertThrows(CancellationException.class, canceled2::join);
			assertTrue(canceled2.isCancelled());
			assertNotSame(canceled, canceled2);
			assertEquals(2, dht.subscribeCalls.get());

			dht.subscribeFailure = null;
			channel.subscribePeer(bob.getId()).get(5, TimeUnit.SECONDS);
			assertEquals(3, dht.subscribeCalls.get());
		}
	}

	@Test
	void cancellingOneSubscribeWaiterKeepsTheSharedSubscription() throws Exception {
		var alice = new CryptoIdentity();
		var bob = new CryptoIdentity();
		var dht = new FakeDhtNode(vertx);
		var releaseSubscribe = new CompletableFuture<Void>();
		dht.subscribeGate = releaseSubscribe;

		try (var channel = new DhtSignalingChannel(dht.asNode(), alice)) {
			var first = channel.subscribePeer(bob.getId());
			var second = channel.subscribePeer(bob.getId());
			assertTrue(first.cancel(false));
			assertFalse(second.isDone());

			releaseSubscribe.complete(null);
			second.get(5, TimeUnit.SECONDS);
			assertTrue(first.isCancelled());
			assertFalse(dht.lastCancelled.get());
			assertEquals(1, dht.subscribeCalls.get());

			channel.unsubscribePeer(bob.getId());
			awaitContext(channel);
			assertTrue(dht.lastCancelled.get());
		}
	}

	@Test
	void ignoresLateCloseAndCandidatesForSupersededSession() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		FakeDhtNode dht = new FakeDhtNode(vertx);

		var aliceToBobSlot = new CryptoIdentity(
				DhtSignalingChannel.deriveSlotKeyPair(alice, bob.getId(), alice.getId(), bob.getId()));
		String session1 = StringUtils.random(16);
		String session2 = StringUtils.random(16);
		byte[] fp = fillBytes(32, 42);

		try (DhtSignalingChannel ch = new DhtSignalingChannel(
				vertx, dht.asNode(), alice, () -> DhtSignalingChannel.SEQUENCE_EPOCH_SECONDS + 3L)) {
			SignalMessage offer1 = SignalMessage.builder(SignalType.OFFER, session1)
					.iceCredentials("ufrag1", "password1111111111111111")
					.certFingerprint(fp)
					.tieBreaker(11L)
					.createdAt(1_700_000_000L)
					.build();
			SignalMessage offer2 = SignalMessage.builder(SignalType.OFFER, session2)
					.iceCredentials("ufrag2", "password2222222222222222")
					.certFingerprint(fp)
					.tieBreaker(22L)
					.createdAt(1_700_000_010L)
					.build();
			ch.send(bob.getId(), offer1).get(5, TimeUnit.SECONDS);
			ch.send(bob.getId(), offer2).get(5, TimeUnit.SECONDS);
			int storesAfterOffer2 = dht.storeCalls.get();

			// Late CLOSE and CANDIDATES for session1 must not overwrite session2's active DHT snapshot.
			ch.send(bob.getId(), SignalMessage.builder(SignalType.CLOSE, session1).reasonCode(0).build())
					.get(5, TimeUnit.SECONDS);
			ch.send(bob.getId(), SignalMessage.builder(SignalType.CANDIDATES, session1)
					.endOfCandidates(true).build())
					.get(5, TimeUnit.SECONDS);
			assertEquals(storesAfterOffer2, dht.storeCalls.get());

			// Trickle candidates for session2 must still coalesce cleanly with session2's OFFER + createdAt.
			SignalCandidate cand2 = new SignalCandidate(1, CandidateType.HOST, TransportType.UDP, 2130706431L,
					new InetSocketAddress(InetAddress.getByName("192.0.2.20"), 5050));
			ch.send(bob.getId(), SignalMessage.builder(SignalType.CANDIDATES, session2)
					.addCandidate(cand2).endOfCandidates(true).build())
					.get(5, TimeUnit.SECONDS);

			Value stored = dht.stored.get(aliceToBobSlot.getId());
			SignalMessage decoded = SignalCodec.decode(stored.decryptData(bob));
			assertEquals(SignalType.OFFER, decoded.getType());
			assertEquals(session2, decoded.getSessionId());
			assertEquals(1_700_000_010L, decoded.getCreatedAt());
			assertEquals(1, decoded.getCandidates().size());
		}
	}

	@Test
	void preservesKnownSequenceNumberAcrossUnsubscribeAndResubscribe() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		FakeDhtNode dht = new FakeDhtNode(vertx);

		var bobToAliceSlot = new CryptoIdentity(
				DhtSignalingChannel.deriveSlotKeyPair(bob, alice.getId(), bob.getId(), alice.getId()));
		SignalMessage offer = SignalMessage.builder(SignalType.OFFER, StringUtils.random(16))
				.iceCredentials("ufragB", "passwordBBBBBBBBBBBBBBBB")
				.certFingerprint(fillBytes(32, 51))
				.tieBreaker(77L)
				.build();
		Value valSeq5 = encryptedValue(bobToAliceSlot, alice.getId(), 5, offer);
		dht.stored.put(bobToAliceSlot.getId(), valSeq5);

		List<SignalMessage> received = new CopyOnWriteArrayList<>();
		try (DhtSignalingChannel ch = new DhtSignalingChannel(
				vertx, dht.asNode(), alice, () -> DhtSignalingChannel.SEQUENCE_EPOCH_SECONDS + 3L)) {
			ch.onMessage((from, msg) -> received.add(msg));

			ch.subscribePeer(bob.getId()).get(5, TimeUnit.SECONDS);
			awaitContext(ch);
			assertEquals(-1, dht.lastKnownSeq.get());
			assertEquals(1, received.size());

			// Unsubscribe and resubscribe must pass knownSequenceNumber=5 and not replay the old offer.
			ch.unsubscribePeer(bob.getId());
			ch.subscribePeer(bob.getId()).get(5, TimeUnit.SECONDS);
			awaitContext(ch);
			assertEquals(5, dht.lastKnownSeq.get());
			assertEquals(1, received.size(), "Old DHT offer at seq=5 must not be replayed on resubscribe");

			// Explicit resetInboundSequence allows resubscribing from -1.
			ch.unsubscribePeer(bob.getId());
			ch.resetInboundSequence(bob.getId());
			ch.subscribePeer(bob.getId()).get(5, TimeUnit.SECONDS);
			awaitContext(ch);
			assertEquals(-1, dht.lastKnownSeq.get());
		}
	}

	@Test
	void discardsAnUpdateStillDecodingWhenThePeerIsUnsubscribed() throws Exception {
		var bob = new CryptoIdentity();
		var channelRef = new AtomicReference<DhtSignalingChannel>();
		var unsubscribeOnce = new AtomicBoolean(true);
		var alice = new CryptoIdentity() {
			@Override
			public byte[] decrypt(Id sender, byte[] nonce, byte[] data) throws CryptoException {
				if (unsubscribeOnce.compareAndSet(true, false)) {
					channelRef.get().unsubscribePeer(bob.getId());
				}
				return super.decrypt(sender, nonce, data);
			}
		};
		var dht = new FakeDhtNode(vertx);
		var bobToAliceSlot = new CryptoIdentity(
				DhtSignalingChannel.deriveSlotKeyPair(bob, alice.getId(), bob.getId(), alice.getId()));
		var message = SignalMessage.builder(SignalType.CLOSE, StringUtils.random(16)).build();
		var value = encryptedValue(bobToAliceSlot, alice.getId(), 7, message);
		var received = new AtomicInteger();

		try (var channel = new DhtSignalingChannel(dht.asNode(), alice)) {
			channelRef.set(channel);
			channel.onMessage((from, msg) -> received.incrementAndGet());
			channel.subscribePeer(bob.getId()).get(5, TimeUnit.SECONDS);

			dht.deliverRaw(bobToAliceSlot.getId(), value);
			awaitContext(channel);
			assertEquals(0, received.get());

			channel.subscribePeer(bob.getId()).get(5, TimeUnit.SECONDS);
			dht.deliverRaw(bobToAliceSlot.getId(), value);
			awaitContext(channel);
			assertEquals(1, received.get());
		}
	}

	@Test
	void constructorUnwrapsVertxOrAcceptsExplicitVertx() {
		var alice = new CryptoIdentity();
		var noVertxDht = new FakeDhtNode(null);

		assertThrows(IllegalArgumentException.class, () -> new DhtSignalingChannel(noVertxDht.asNode(), alice));
		try (var explicit = new DhtSignalingChannel(vertx, noVertxDht.asNode(), alice)) {
			assertNotNull(explicit);
		}
	}

	@Test
	void recoversWhenExpiredDhtSlotRestartsSequence() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		FakeDhtNode dht = new FakeDhtNode(vertx);

		var aliceToBobSlot = new CryptoIdentity(
				DhtSignalingChannel.deriveSlotKeyPair(alice, bob.getId(), alice.getId(), bob.getId()));
		long t1 = DhtSignalingChannel.SEQUENCE_EPOCH_SECONDS + 100L;
		long t2 = DhtSignalingChannel.SEQUENCE_EPOCH_SECONDS + 5_000L;

		List<SignalMessage> bobReceived = new CopyOnWriteArrayList<>();
		try (DhtSignalingChannel bobCh = new DhtSignalingChannel(vertx, dht.asNode(), bob, () -> t1)) {
			bobCh.onMessage((from, msg) -> bobReceived.add(msg));
			bobCh.subscribePeer(alice.getId()).get(5, TimeUnit.SECONDS);

			// First generation: Alice publishes at epoch floor t1 (seq=100) and Bob receives it.
			try (DhtSignalingChannel aliceRun1 = new DhtSignalingChannel(vertx, dht.asNode(), alice, () -> t1)) {
				SignalMessage offer1 = SignalMessage.builder(SignalType.OFFER, StringUtils.random(16))
						.iceCredentials("ufrag1", "password1111111111111111")
						.certFingerprint(fillBytes(32, 61))
						.tieBreaker(10L)
						.createdAt(t1)
						.build();
				aliceRun1.send(bob.getId(), offer1).get(5, TimeUnit.SECONDS);
				Value stored1 = dht.stored.get(aliceToBobSlot.getId());
				assertEquals(100, stored1.getSequenceNumber());
				dht.deliver(aliceToBobSlot.getId(), stored1);
				awaitContext(bobCh);
				assertEquals(1, bobReceived.size());
			}

			// DHT value expires and Bob resubscribes with cached watermark 100.
			dht.stored.clear();
			bobCh.unsubscribePeer(alice.getId());
			bobCh.subscribePeer(alice.getId()).get(5, TimeUnit.SECONDS);
			assertEquals(100, dht.lastKnownSeq.get());

			// Alice restarts later at t2; epoch floor (5000) exceeds Bob's watermark (100).
			try (DhtSignalingChannel aliceRun2 = new DhtSignalingChannel(vertx, dht.asNode(), alice, () -> t2)) {
				SignalMessage offer2 = SignalMessage.builder(SignalType.OFFER, StringUtils.random(16))
						.iceCredentials("ufrag2", "password2222222222222222")
						.certFingerprint(fillBytes(32, 63))
						.tieBreaker(20L)
						.createdAt(t2)
						.build();
				aliceRun2.send(bob.getId(), offer2).get(5, TimeUnit.SECONDS);
				Value stored2 = dht.stored.get(aliceToBobSlot.getId());
				assertEquals(5_000, stored2.getSequenceNumber());
				dht.deliver(aliceToBobSlot.getId(), stored2);
				awaitContext(bobCh);
				assertEquals(2, bobReceived.size(),
						"Fresh offer after DHT expiry must exceed long-running receiver's old watermark");
			}

			// A non-epoch peer restarting at seq=0 is filtered by Node.subscribeValue's monotonic watermark
			// until the receiver explicitly resets and resubscribes from -1.
			SignalMessage offer3 = SignalMessage.builder(SignalType.OFFER, StringUtils.random(16))
					.iceCredentials("ufrag3", "password3333333333333333")
					.certFingerprint(fillBytes(32, 65))
					.tieBreaker(30L)
					.createdAt(t2 + 60L)
					.build();
			Value resetVal = encryptedValue(aliceToBobSlot, bob.getId(), 0, offer3);
			dht.stored.put(aliceToBobSlot.getId(), resetVal);
			dht.deliver(aliceToBobSlot.getId(), resetVal);
			awaitContext(bobCh);
			assertEquals(2, bobReceived.size(),
					"Monotonic DHT subscription must filter seq=0 below active watermark 5000");

			bobCh.unsubscribePeer(alice.getId());
			bobCh.resetInboundSequence(alice.getId());
			bobCh.subscribePeer(alice.getId()).get(5, TimeUnit.SECONDS);
			awaitContext(bobCh);
			assertEquals(-1, dht.lastKnownSeq.get());
			assertEquals(3, bobReceived.size(),
					"Explicit resetInboundSequence + resubscribe must recover a peer restarted at seq=0");
		}
	}

	@Test
	void reentrantCallsDuringSynchronousSubscribeDeliveryDoNotRecurse() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		FakeDhtNode dht = new FakeDhtNode(vertx);

		var bobToAliceSlot = new CryptoIdentity(
				DhtSignalingChannel.deriveSlotKeyPair(bob, alice.getId(), bob.getId(), alice.getId()));
		SignalMessage offer = SignalMessage.builder(SignalType.OFFER, StringUtils.random(16))
				.iceCredentials("ufragBob", "passwordBob1234567890123")
				.certFingerprint(fillBytes(32, 71))
				.tieBreaker(77L)
				.build();
		dht.stored.put(bobToAliceSlot.getId(), encryptedValue(bobToAliceSlot, alice.getId(), 5, offer));

		AtomicInteger delivered = new AtomicInteger();
		List<Throwable> callbackErrors = new CopyOnWriteArrayList<>();
		CompletableFuture<CompletableFuture<Void>> sendFutureRef = new CompletableFuture<>();
		try (DhtSignalingChannel ch = new DhtSignalingChannel(
				vertx, dht.asNode(), alice, () -> DhtSignalingChannel.SEQUENCE_EPOCH_SECONDS + 10L)) {
			AutoCloseable firstListener = ch.onMessage((from, msg) -> {
				delivered.incrementAndGet();
				try {
					ch.subscribePeer(from);
					SignalMessage answer = SignalMessage.builder(SignalType.ANSWER, msg.getSessionId())
							.iceCredentials("ufragAlice", "passwordAlice12345678901")
							.certFingerprint(fillBytes(32, 72))
							.build();
					sendFutureRef.complete(ch.send(from, answer));
				} catch (Throwable t) {
					callbackErrors.add(t);
					sendFutureRef.completeExceptionally(t);
				}
			});

			ch.subscribePeer(bob.getId()).get(5, TimeUnit.SECONDS);
			sendFutureRef.get(5, TimeUnit.SECONDS).get(5, TimeUnit.SECONDS);
			assertEquals(1, delivered.get());
			assertTrue(callbackErrors.isEmpty(), "Reentrant calls must not fail: " + callbackErrors);
			assertEquals(1, dht.storeCalls.get());
			firstListener.close();

			// Also verify reentrant unsubscribePeer + resetInboundSequence during synchronous delivery.
			ch.unsubscribePeer(bob.getId());
			awaitContext(ch);
			dht.lastCancelled.set(false);
			dht.stored.put(bobToAliceSlot.getId(), encryptedValue(bobToAliceSlot, alice.getId(), 6, offer));
			ch.onMessage((from, msg) -> {
				try {
					ch.unsubscribePeer(from);
					ch.resetInboundSequence(from);
				} catch (Throwable t) {
					callbackErrors.add(t);
				}
			});
			CompletableFuture<Void> resub = ch.subscribePeer(bob.getId());
			assertThrows(CancellationException.class, resub::join);
			awaitContext(ch);
			assertTrue(resub.isCancelled());
			assertTrue(dht.lastCancelled.get());
			assertTrue(callbackErrors.isEmpty(), "Reentrant teardown must not fail: " + callbackErrors);
		}
	}

	@Test
	void unsubscribePeerCancelsInFlightSubscribeAndLateSubscription() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		FakeDhtNode dht = new FakeDhtNode(vertx);
		CompletableFuture<Void> gate = new CompletableFuture<>();
		dht.subscribeGate = gate;

		try (DhtSignalingChannel ch = new DhtSignalingChannel(dht.asNode(), alice)) {
			CompletableFuture<Void> pending = ch.subscribePeer(bob.getId());
			awaitContext(ch);
			assertFalse(pending.isDone());

			ch.unsubscribePeer(bob.getId());
			awaitContext(ch);
			assertTrue(pending.isCancelled());
			assertThrows(CancellationException.class, pending::join);

			// Late DHT subscription completion must immediately cancel the obsolete Subscription.
			gate.complete(null);
			awaitContext(ch);
			assertTrue(dht.lastCancelled.get());

			// A subsequent subscribePeer must succeed cleanly.
			dht.lastCancelled.set(false);
			ch.subscribePeer(bob.getId()).get(5, TimeUnit.SECONDS);
			assertFalse(dht.lastCancelled.get());
			assertEquals(2, dht.subscribeCalls.get());
		}
	}

	@Test
	void unsubscribeKeepsSubscriptionRetriedFromCancellationCallback() throws Exception {
		CryptoIdentity alice = new CryptoIdentity();
		CryptoIdentity bob = new CryptoIdentity();
		FakeDhtNode dht = new FakeDhtNode(vertx);
		CompletableFuture<Void> originalGate = new CompletableFuture<>();
		dht.subscribeGate = originalGate;

		try (DhtSignalingChannel ch = new DhtSignalingChannel(dht.asNode(), alice)) {
			CompletableFuture<CompletableFuture<Void>> retry = new CompletableFuture<>();
			ch.runOnContext(() -> ch.subscribePeer(bob.getId()).whenComplete((value, failure) -> {
				if (failure instanceof CancellationException) {
					retry.complete(ch.subscribePeer(bob.getId()));
				} else {
					retry.completeExceptionally(new AssertionError("Expected an unsubscribe cancellation", failure));
				}
			}));
			awaitContext(ch);
			dht.subscribeGate = CompletableFuture.completedFuture(null);
			ch.unsubscribePeer(bob.getId());
			retry.get(5, TimeUnit.SECONDS).get(5, TimeUnit.SECONDS);
			assertEquals(2, dht.subscribeCalls.get());
			assertEquals(1, dht.listeners.size());

			ch.close();
			awaitContext(ch);
			assertTrue(dht.listeners.isEmpty(), "Close must cancel the retried subscription");
		} finally {
			originalGate.complete(null);
		}
	}

	private static Value encryptedValue(CryptoIdentity slotIdentity, Id recipient, int seq, SignalMessage msg)
			throws ChannelException {
		return Value.encryptedBuilder()
				.identity(slotIdentity)
				.recipient(recipient)
				.sequenceNumber(seq)
				.data(SignalCodec.encode(msg))
				.build();
	}

	private static final class FakeDhtNode {
		private final @Nullable Vertx vertx;
		final Map<Id, Value> stored = new ConcurrentHashMap<>();
		final Map<Id, SubscriptionListener<Value>> listeners = new ConcurrentHashMap<>();
		final Map<Id, AtomicInteger> subscriptionWatermarks = new ConcurrentHashMap<>();
		final AtomicInteger subscribeCalls = new AtomicInteger();
		final AtomicInteger storeCalls = new AtomicInteger();
		final AtomicInteger lastKnownSeq = new AtomicInteger(-99);
		final AtomicBoolean lastCancelled = new AtomicBoolean();
		volatile CompletableFuture<Void> subscribeGate = CompletableFuture.completedFuture(null);
		volatile AnnounceResult nextAnnounceResult = AnnounceResult.of(List.of(
				new AnnounceResult.Target(Id.random(), AnnounceResult.Outcome.ACKNOWLEDGED, null)));
		volatile Supplier<RuntimeException> subscribeFailure;

		FakeDhtNode(@Nullable Vertx vertx) {
			this.vertx = vertx;
		}

		@SuppressWarnings("unchecked")
		Node asNode() {
			return (Node) Proxy.newProxyInstance(
					Node.class.getClassLoader(),
					new Class<?>[]{Node.class},
					(proxy, method, args) -> {
						switch (method.getName()) {
							case "unwrap": {
								Class<?> clazz = (Class<?>) args[0];
								return vertx != null && clazz.isInstance(vertx)
										? Optional.of(clazz.cast(vertx))
										: Optional.empty();
							}
							case "findValue": {
								Id id = (Id) args[0];
								return CompletableFuture.completedFuture(Optional.ofNullable(stored.get(id)));
							}
							case "storeValue": {
								Value val = (Value) args[0];
								storeCalls.incrementAndGet();
								stored.put(val.getId(), val);
								return CompletableFuture.completedFuture(nextAnnounceResult);
							}
							case "subscribeValue": {
								subscribeCalls.incrementAndGet();
								var failure = subscribeFailure;
								if (failure != null) {
									throw failure.get();
								}
								Id id = (Id) args[0];
								int knownSeq = args.length == 3 ? (Integer) args[1] : -1;
								lastKnownSeq.set(knownSeq);
								SubscriptionListener<Value> listener =
										(SubscriptionListener<Value>) args[args.length - 1];
								return subscribeGate.thenApply(ignored -> {
									AtomicInteger wm = new AtomicInteger(knownSeq);
									listeners.put(id, listener);
									subscriptionWatermarks.put(id, wm);
									Value existing = stored.get(id);
									if (existing != null && existing.getSequenceNumber() > wm.get()) {
										wm.set(existing.getSequenceNumber());
										listener.onUpdate(existing);
									}
									return new Subscription() {
										private volatile boolean cancelled;

										@Override
										public Id getTarget() {
											return id;
										}

										@Override
										public int getSubscribedNodes() {
											return cancelled ? 0 : 1;
										}

										@Override
										public boolean isCancelled() {
											return cancelled;
										}

										@Override
										public CompletableFuture<Void> cancel() {
											cancelled = true;
											lastCancelled.set(true);
											listeners.remove(id, listener);
											subscriptionWatermarks.remove(id, wm);
											return CompletableFuture.completedFuture(null);
										}
									};
								});
							}
							default:
								throw new UnsupportedOperationException("Unexpected Node method: " + method.getName());
						}
					});
		}

		void deliver(Id slotId, Value value) {
			SubscriptionListener<Value> listener = listeners.get(slotId);
			AtomicInteger wm = subscriptionWatermarks.get(slotId);
			if (listener != null && wm != null && value.getSequenceNumber() > wm.get()) {
				wm.set(value.getSequenceNumber());
				listener.onUpdate(value);
			}
		}

		void deliverRaw(Id slotId, Value value) {
			SubscriptionListener<Value> listener = listeners.get(slotId);
			if (listener != null) {
				listener.onUpdate(value);
			}
		}
	}
}
