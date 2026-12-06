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

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.BiConsumer;
import java.util.function.LongSupplier;

import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import io.bosonnetwork.Id;
import io.bosonnetwork.Identity;
import io.bosonnetwork.Node;
import io.bosonnetwork.Subscription;
import io.bosonnetwork.Value;
import io.bosonnetwork.crypto.CryptoBox;
import io.bosonnetwork.crypto.CryptoException;
import io.bosonnetwork.crypto.CryptoIdentity;
import io.bosonnetwork.crypto.Hash;
import io.bosonnetwork.crypto.Signature;
import io.bosonnetwork.ice.CandidateType;
import io.bosonnetwork.vertx.ContextualFuture;
import io.vertx.core.Future;
import io.vertx.core.Promise;

/**
 * Reference {@link SignalingChannel} backed by Boson DHT encrypted mutable values and
 * {@link Node#subscribeValue}.
 *
 * <p>For each ordered pair {@code (senderId, receiverId)}, both endpoints deterministically derive
 * a private directional Ed25519 slot keypair from their Curve25519 Diffie-Hellman shared secret
 * using {@link Identity#encrypt(Id, byte[], byte[])}. Because DHT mutable values overwrite by
 * sequence number rather than queuing, this adapter automatically merges cumulative candidate
 * snapshots for active OFFER/ANSWER sessions so late-arriving trickled candidates never drop
 * earlier candidates or credentials, while staying strictly within the 808-byte encrypted DHT
 * plaintext budget.
 *
 * <p>Call {@link #subscribePeer(Id)} for each peer from whom incoming offers or answers are
 * expected. Outbound sequence numbers use a wall-clock epoch-seconds floor (offset from
 * {@code 2025-01-01T00:00:00Z}) combined with an initial {@link Node#findValue(Id)} lookup so
 * senders restarting after DHT value expiry exceed a long-running receiver's cached subscription
 * watermark. If a peer without an epoch floor ever resets its slot to sequence {@code 0}, callers
 * may explicitly call {@link #unsubscribePeer(Id)}, {@link #resetInboundSequence(Id)}, and
 * {@link #subscribePeer(Id)} to start a fresh subscription from {@code -1}.
 */
public final class DhtSignalingChannel implements SignalingChannel, AutoCloseable {
	private static final Logger log = LoggerFactory.getLogger(DhtSignalingChannel.class);

	private static final byte[] SLOT_NONCE_PREFIX = "boson:datachannel:dht-slot-nonce:v1:".getBytes(StandardCharsets.US_ASCII);
	private static final byte[] SLOT_PLAINTEXT = "boson:datachannel:dht-slot:v1".getBytes(StandardCharsets.US_ASCII);
	private static final int MAX_PLAINTEXT_BYTES = Value.MAX_ENCRYPTED_DATA_BYTES - CryptoBox.MAC_BYTES;
	// 2025-01-01T00:00:00Z epoch offset for monotonic DHT sequence floors (fits in signed 32-bit int until 2093).
	static final long SEQUENCE_EPOCH_SECONDS = 1_735_689_600L;

	private final Node node;
	private final Identity localIdentity;
	private final LongSupplier clockSeconds;
	private final List<BiConsumer<Id, SignalMessage>> listeners = new CopyOnWriteArrayList<>();
	private final Map<Id, OutboundSlot> outboundSlots = new ConcurrentHashMap<>();
	private final Map<Id, Subscription> subscriptions = new ConcurrentHashMap<>();
	private final Map<Id, CompletableFuture<Void>> pendingSubscriptions = new ConcurrentHashMap<>();
	private final Map<Id, Integer> highestInboundSeq = new ConcurrentHashMap<>();
	private volatile boolean closed;

	/**
	 * Creates a DHT signaling adapter using {@code node} both as DHT transport and local identity.
	 *
	 * @param node running Boson DHT node ({@code KadNode} or {@code HiggsNode})
	 */
	public DhtSignalingChannel(Node node) {
		this(node, node);
	}

	/**
	 * Creates a DHT signaling adapter using {@code node} for DHT storage/subscriptions and
	 * {@code localIdentity} for DH slot derivation and end-to-end encryption.
	 *
	 * @param node          running Boson DHT node
	 * @param localIdentity local peer identity
	 */
	public DhtSignalingChannel(Node node, Identity localIdentity) {
		this(node, localIdentity, () -> System.currentTimeMillis() / 1000L);
	}

	DhtSignalingChannel(Node node, Identity localIdentity, LongSupplier clockSeconds) {
		this.node = Objects.requireNonNull(node, "node");
		this.localIdentity = Objects.requireNonNull(localIdentity, "localIdentity");
		this.clockSeconds = Objects.requireNonNull(clockSeconds, "clockSeconds");
	}

	/**
	 * Derives the deterministic directional slot keypair for signaling from {@code senderId}
	 * to {@code receiverId}. Both endpoints compute the exact same keypair.
	 *
	 * @param localIdentity local endpoint identity (either {@code senderId} or {@code receiverId})
	 * @param remotePeerId  remote endpoint id
	 * @param senderId      direction sender id
	 * @param receiverId    direction receiver id
	 * @return directional Ed25519 slot keypair
	 */
	static Signature.KeyPair deriveSlotKeyPair(Identity localIdentity, Id remotePeerId,
			Id senderId, Id receiverId) throws ChannelException {
		MessageDigest nonceSha = Hash.sha256();
		nonceSha.update(SLOT_NONCE_PREFIX);
		nonceSha.update(senderId.bytesUnsafe());
		nonceSha.update(receiverId.bytesUnsafe());
		byte[] nonceFull = nonceSha.digest();
		byte[] nonce = Arrays.copyOf(nonceFull, Value.NONCE_BYTES);

		byte[] ciphertext;
		try {
			ciphertext = localIdentity.encrypt(remotePeerId, nonce, SLOT_PLAINTEXT);
		} catch (CryptoException e) {
			throw new ChannelException(ChannelException.ErrorCode.SIGNALING_ERROR,
					"Failed to derive DHT signaling slot for peer " + remotePeerId, e);
		}
		byte[] seed = Hash.sha256(ciphertext);
		return Signature.KeyPair.fromSeed(seed);
	}

	/**
	 * Subscribes to incoming DHT signaling updates from {@code remotePeerId}.
	 * Calling this method for an already-subscribed peer returns immediately.
	 *
	 * @param remotePeerId remote peer id to watch for offers, answers, and candidates
	 * @return a future completing when the DHT subscription is established
	 */
	public CompletableFuture<Void> subscribePeer(Id remotePeerId) {
		Objects.requireNonNull(remotePeerId, "remotePeerId");
		if (closed) {
			return ContextualFuture.failedFuture(new ChannelException(
					ChannelException.ErrorCode.CLOSED, "DhtSignalingChannel is closed"));
		}
		if (subscriptions.containsKey(remotePeerId)) {
			return ContextualFuture.succeededFuture();
		}

		Promise<Void> createPromise = Promise.promise();
		CompletableFuture<Void> created = ContextualFuture.of(createPromise.future());
		CompletableFuture<Void> inFlight = pendingSubscriptions.putIfAbsent(remotePeerId, created);
		if (inFlight != null) {
			return inFlight;
		}

		if (subscriptions.containsKey(remotePeerId)) {
			pendingSubscriptions.remove(remotePeerId, created);
			createPromise.tryComplete();
			return created;
		}

		try {
			Signature.KeyPair inboundSlot = deriveSlotKeyPair(
					localIdentity, remotePeerId, remotePeerId, localIdentity.getId());
			Id slotId = Id.of(inboundSlot.publicKey().bytes());
			int knownSeq = highestInboundSeq.getOrDefault(remotePeerId, -1);

			node.subscribeValue(slotId, knownSeq, value -> onInboundValue(remotePeerId, value))
					.whenComplete((sub, err) -> {
						if (err != null) {
							pendingSubscriptions.remove(remotePeerId, created);
							createPromise.tryFail(err);
							return;
						}
						if (closed) {
							sub.cancel();
							pendingSubscriptions.remove(remotePeerId, created);
							createPromise.tryFail(new ChannelException(
									ChannelException.ErrorCode.CLOSED, "DhtSignalingChannel is closed"));
							return;
						}
						Subscription existing = subscriptions.putIfAbsent(remotePeerId, sub);
						if (existing != null) {
							sub.cancel();
						} else if (closed) {
							if (subscriptions.remove(remotePeerId, sub)) {
								sub.cancel();
							}
							pendingSubscriptions.remove(remotePeerId, created);
							createPromise.tryFail(new ChannelException(
									ChannelException.ErrorCode.CLOSED, "DhtSignalingChannel is closed"));
							return;
						}
						pendingSubscriptions.remove(remotePeerId, created);
						createPromise.tryComplete();
					});
		} catch (ChannelException | RuntimeException | Error e) {
			pendingSubscriptions.remove(remotePeerId, created);
			createPromise.tryFail(e);
			if (e instanceof Error) {
				throw (Error) e;
			}
		}
		return created;
	}

	/**
	 * Cancels the DHT subscription for {@code remotePeerId}, if active.
	 *
	 * @param remotePeerId remote peer id
	 */
	public void unsubscribePeer(Id remotePeerId) {
		Subscription sub = subscriptions.remove(remotePeerId);
		if (sub != null) {
			sub.cancel();
		}
	}

	/**
	 * Clears the cached inbound sequence watermark for {@code remotePeerId}, allowing a subsequent
	 * {@link #subscribePeer(Id)} call to accept a new slot generation starting from sequence {@code 0}.
	 *
	 * @param remotePeerId remote peer id
	 */
	public void resetInboundSequence(Id remotePeerId) {
		Objects.requireNonNull(remotePeerId, "remotePeerId");
		highestInboundSeq.remove(remotePeerId);
	}

	@Override
	public CompletableFuture<Void> send(Id remotePeerId, SignalMessage message) {
		Objects.requireNonNull(remotePeerId, "remotePeerId");
		Objects.requireNonNull(message, "message");
		if (closed) {
			return ContextualFuture.failedFuture(new ChannelException(
					ChannelException.ErrorCode.CLOSED, "DhtSignalingChannel is closed"));
		}

		OutboundSlot slot = outboundSlots.get(remotePeerId);
		if (slot == null) {
			try {
				Signature.KeyPair slotKeyPair = deriveSlotKeyPair(
						localIdentity, remotePeerId, localIdentity.getId(), remotePeerId);
				slot = outboundSlots.computeIfAbsent(remotePeerId, id -> {
					CryptoIdentity slotIdentity = new CryptoIdentity(slotKeyPair);
					OutboundSlot created = new OutboundSlot(slotIdentity);
					seedSlotSequence(created);
					return created;
				});
			} catch (ChannelException e) {
				return ContextualFuture.failedFuture(e);
			} catch (RuntimeException e) {
				return ContextualFuture.failedFuture(new ChannelException(
						ChannelException.ErrorCode.SIGNALING_ERROR,
						"Failed to initialize DHT signaling slot for peer " + remotePeerId, e));
			}
		}
		OutboundSlot resolvedSlot = slot;

		synchronized (resolvedSlot) {
			Future<Void> prev = resolvedSlot.sendChain;
			Future<Void> next = prev.transform((ignored, err) -> Future.<Void>succeededFuture())
					.compose(v -> {
						if (closed) {
							return Future.failedFuture(new ChannelException(
									ChannelException.ErrorCode.CLOSED, "DhtSignalingChannel is closed"));
						}
						Future<Void> subReady = (message.getType() == SignalType.CLOSE)
								? Future.succeededFuture() : Future.fromCompletionStage(subscribePeer(remotePeerId));
						return subReady.compose(vv -> {
							if (closed) {
								return Future.failedFuture(new ChannelException(
										ChannelException.ErrorCode.CLOSED, "DhtSignalingChannel is closed"));
							}
							Value value;
							synchronized (resolvedSlot) {
								SignalMessage snapshot = resolvedSlot.mergeForSnapshot(message);
								if (snapshot == null) {
									return Future.succeededFuture();
								}
								byte[] encoded;
								try {
									encoded = encodeFittingBudget(snapshot);
								} catch (ChannelException e) {
									return Future.failedFuture(e);
								}
								int floor = currentEpochSequenceFloor();
								if (floor > resolvedSlot.nextSequence) {
									resolvedSlot.nextSequence = floor;
								}
								int seq = resolvedSlot.nextSequence++;
								value = Value.encryptedBuilder()
										.identity(resolvedSlot.identity)
										.recipient(remotePeerId)
										.sequenceNumber(seq)
										.data(encoded)
										.build();
							}
							return Future.fromCompletionStage(node.storeValue(value)).compose(result -> {
								if (!result.isAnnounced()) {
									String status = String.valueOf(result.status());
									return Future.failedFuture(new ChannelException(
											ChannelException.ErrorCode.SIGNALING_ERROR,
											"DHT signaling value was not announced to any node (status="
													+ status + ")"));
								}
								return Future.succeededFuture();
							});
						});
					});
			resolvedSlot.sendChain = next;
			return ContextualFuture.of(next);
		}
	}

	private int currentEpochSequenceFloor() {
		long delta = clockSeconds.getAsLong() - SEQUENCE_EPOCH_SECONDS;
		if (delta <= 0L) {
			return 0;
		}
		return (int) Math.min(delta, Integer.MAX_VALUE - 65_536L);
	}

	private Future<Void> seedSlotSequence(OutboundSlot slot) {
		int initialFloor = currentEpochSequenceFloor();
		synchronized (slot) {
			if (initialFloor > slot.nextSequence) {
				slot.nextSequence = initialFloor;
			}
		}
		try {
			slot.sendChain = Future.fromCompletionStage(node.findValue(slot.identity.getId())).andThen(ar -> {
				if (ar.failed()) {
					log.debug("Initial DHT sequence lookup for slot {} failed (using epoch floor): {}",
							slot.identity.getId(), ar.cause().getMessage());
					return;
				}
				if (ar.result().isPresent()) {
					int existingSeq = ar.result().get().getSequenceNumber();
					int floor = currentEpochSequenceFloor();
					int candidate = Math.max(floor, existingSeq + 1);
					synchronized (slot) {
						if (candidate > slot.nextSequence) {
							slot.nextSequence = candidate;
						}
					}
				}
			}).<Void>mapEmpty();

			return slot.sendChain;
		} catch (RuntimeException e) {
			log.debug("Initial DHT sequence lookup threw for slot {} (using epoch floor): {}",
					slot.identity.getId(), e.getMessage());
			return Future.succeededFuture();
		}
	}

	@Override
	public AutoCloseable onMessage(BiConsumer<Id, SignalMessage> listener) {
		Objects.requireNonNull(listener, "listener");
		listeners.add(listener);
		return () -> listeners.remove(listener);
	}

	@Override
	public void close() {
		closed = true;
		for (Subscription sub : subscriptions.values()) {
			sub.cancel();
		}
		subscriptions.clear();
		pendingSubscriptions.clear();
		highestInboundSeq.clear();
		outboundSlots.clear();
		listeners.clear();
	}

	private void onInboundValue(Id remotePeerId, Value value) {
		if (closed || !value.isEncrypted()) {
			return;
		}
		SignalMessage message;
		try {
			byte[] plain = value.decryptData(localIdentity);
			message = SignalCodec.decode(plain);
		} catch (Exception e) {
			log.debug("Ignoring unreadable DHT signaling value from {}: {}", remotePeerId, e.getMessage());
			return;
		}

		int seq = value.getSequenceNumber();
		boolean[] accepted = {false};
		highestInboundSeq.compute(remotePeerId, (id, prev) -> {
			if (prev != null && seq <= prev) {
				return prev;
			}
			accepted[0] = true;
			return seq;
		});
		if (!accepted[0]) {
			log.debug("Ignoring stale or duplicate DHT signaling value from {} (seq={})", remotePeerId, seq);
			return;
		}

		for (BiConsumer<Id, SignalMessage> listener : listeners) {
			try {
				listener.accept(remotePeerId, message);
			} catch (RuntimeException e) {
				log.warn("Signaling listener threw exception for peer {}", remotePeerId, e);
			}
		}
	}

	static byte[] encodeFittingBudget(SignalMessage message) throws ChannelException {
		byte[] encoded = SignalCodec.encode(message);
		if (encoded.length <= MAX_PLAINTEXT_BYTES) {
			return encoded;
		}
		// Trim lowest-priority candidates until the cumulative snapshot fits the DHT ceiling,
		// preserving at least one RELAYED and one SERVER_REFLEXIVE fallback whenever possible.
		List<SignalCandidate> trimmed = new ArrayList<>(message.getCandidates());
		trimmed.sort((a, b) -> Long.compare(b.getPriority(), a.getPriority()));
		SignalCandidate protectedRelayed = firstOfType(trimmed, CandidateType.RELAYED);
		SignalCandidate protectedSrflx = firstOfType(trimmed, CandidateType.SERVER_REFLEXIVE);

		while (!trimmed.isEmpty()) {
			int dropIdx = findLowestPriorityDroppableIndex(trimmed, protectedRelayed, protectedSrflx);
			if (dropIdx < 0) {
				if (protectedSrflx != null) {
					protectedSrflx = null;
					continue;
				}
				if (protectedRelayed != null) {
					protectedRelayed = null;
					continue;
				}
				dropIdx = trimmed.size() - 1;
			}
			trimmed.remove(dropIdx);
			SignalMessage.Builder b = SignalMessage.builder(message.getType(), message.getSessionId())
					.version(message.getVersion())
					.candidates(trimmed)
					.endOfCandidates(message.isEndOfCandidates())
					.alpn(message.getAlpn())
					.tieBreaker(message.getTieBreaker())
					.reasonCode(message.getReasonCode())
					.createdAt(message.getCreatedAt());
			if (message.getIceUfrag() != null && message.getIcePassword() != null) {
				b.iceCredentials(message.getIceUfrag(), message.getIcePassword());
			}
			if (message.getCertFingerprint() != null) {
				b.certFingerprint(message.getCertFingerprint());
			}
			encoded = SignalCodec.encode(b.build());
			if (encoded.length <= MAX_PLAINTEXT_BYTES) {
				return encoded;
			}
		}
		throw new ChannelException(ChannelException.ErrorCode.SIGNALING_ERROR,
				"Signaling message exceeds DHT encrypted plaintext ceiling (" + MAX_PLAINTEXT_BYTES + " bytes)");
	}

	private static @Nullable SignalCandidate firstOfType(List<SignalCandidate> sorted, CandidateType type) {
		for (SignalCandidate c : sorted) {
			if (c.getType() == type) {
				return c;
			}
		}
		return null;
	}

	private static int findLowestPriorityDroppableIndex(List<SignalCandidate> sorted,
			@Nullable SignalCandidate protectedRelayed, @Nullable SignalCandidate protectedSrflx) {
		for (int i = sorted.size() - 1; i >= 0; i--) {
			SignalCandidate c = sorted.get(i);
			if (c == protectedRelayed || c == protectedSrflx) {
				continue;
			}
			return i;
		}
		return -1;
	}

	private static final class OutboundSlot {
		final Identity identity;
		int nextSequence;
		Future<Void> sendChain = Future.succeededFuture();
		byte @Nullable [] activeSessionId;
		@Nullable SignalMessage baseSessionMessage;
		final Set<SignalCandidate> accumulatedCandidates = new LinkedHashSet<>();
		boolean endOfCandidates;

		OutboundSlot(Identity identity) {
			this.identity = identity;
		}

		@Nullable SignalMessage mergeForSnapshot(SignalMessage incoming) {
			if (incoming.getType() == SignalType.CLOSE) {
				if (activeSessionId != null && !Arrays.equals(activeSessionId, incoming.getSessionId())) {
					// Do not let a late CLOSE for an older session clobber a newer active session's slot.
					return null;
				}
				activeSessionId = null;
				baseSessionMessage = null;
				accumulatedCandidates.clear();
				endOfCandidates = false;
				return incoming;
			}
			if (incoming.getType() == SignalType.OFFER || incoming.getType() == SignalType.ANSWER) {
				activeSessionId = incoming.getSessionId();
				baseSessionMessage = incoming;
				accumulatedCandidates.clear();
				accumulatedCandidates.addAll(incoming.getCandidates());
				endOfCandidates = incoming.isEndOfCandidates();
				return incoming;
			}
			// CANDIDATES update: coalesce with active OFFER/ANSWER snapshot so overwrite keeps credentials+candidates.
			if (activeSessionId != null && !Arrays.equals(activeSessionId, incoming.getSessionId())) {
				// Ignore late trickle candidates belonging to a superseded session.
				return null;
			}
			if (baseSessionMessage != null && activeSessionId != null) {
				accumulatedCandidates.addAll(incoming.getCandidates());
				endOfCandidates = endOfCandidates || incoming.isEndOfCandidates();
				SignalMessage.Builder b = SignalMessage.builder(baseSessionMessage.getType(), activeSessionId)
						.version(baseSessionMessage.getVersion())
						.candidates(new ArrayList<>(accumulatedCandidates))
						.endOfCandidates(endOfCandidates)
						.alpn(baseSessionMessage.getAlpn())
						.tieBreaker(baseSessionMessage.getTieBreaker())
						.createdAt(baseSessionMessage.getCreatedAt());
				if (baseSessionMessage.getIceUfrag() != null && baseSessionMessage.getIcePassword() != null) {
					b.iceCredentials(baseSessionMessage.getIceUfrag(), baseSessionMessage.getIcePassword());
				}
				if (baseSessionMessage.getCertFingerprint() != null) {
					b.certFingerprint(baseSessionMessage.getCertFingerprint());
				}
				return b.build();
			}
			return incoming;
		}
	}
}
