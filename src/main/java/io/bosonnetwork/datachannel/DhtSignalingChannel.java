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
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.function.BiConsumer;
import java.util.function.LongSupplier;

import io.vertx.core.Future;
import io.vertx.core.Promise;
import io.vertx.core.Vertx;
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

	private final VertxContext context;
	private final Node node;
	private final Identity localIdentity;
	private final LongSupplier clockSeconds;
	// All mutable collections and slot state below are owned exclusively by context.
	private final List<BiConsumer<Id, SignalMessage>> listeners = new ArrayList<>();
	private final Map<Id, OutboundSlot> outboundSlots = new HashMap<>();
	private final Map<Id, InboundSlot> subscriptions = new HashMap<>();
	private volatile boolean closed;

	/**
	 * Creates a DHT signaling adapter using {@code node} both as DHT transport and local identity.
	 * The underlying {@link Vertx} instance is obtained via {@link Node#unwrap(Class)}.
	 *
	 * @param node running Boson DHT node ({@code KadNode} or {@code HiggsNode})
	 */
	public DhtSignalingChannel(Node node) {
		this(node, node);
	}

	/**
	 * Creates a DHT signaling adapter using {@code node} for DHT storage/subscriptions and
	 * {@code localIdentity} for DH slot derivation and end-to-end encryption.
	 * The underlying {@link Vertx} instance is obtained via {@link Node#unwrap(Class)}.
	 *
	 * @param node          running Boson DHT node
	 * @param localIdentity local peer identity
	 */
	public DhtSignalingChannel(Node node, Identity localIdentity) {
		this(unwrapVertx(node), node, localIdentity);
	}

	/**
	 * Creates a DHT signaling adapter bound to {@code vertx}, using {@code node} both as DHT
	 * transport and local identity.
	 *
	 * @param vertx Vert.x instance
	 * @param node  running Boson DHT node
	 */
	public DhtSignalingChannel(Vertx vertx, Node node) {
		this(vertx, node, node);
	}

	/**
	 * Creates a DHT signaling adapter bound to {@code vertx}, using {@code node} for DHT
	 * storage/subscriptions and {@code localIdentity} for DH slot derivation and end-to-end
	 * encryption.
	 *
	 * @param vertx         Vert.x instance
	 * @param node          running Boson DHT node
	 * @param localIdentity local peer identity
	 */
	public DhtSignalingChannel(Vertx vertx, Node node, Identity localIdentity) {
		this(vertx, node, localIdentity, () -> System.currentTimeMillis() / 1000L);
	}

	DhtSignalingChannel(Vertx vertx, Node node, Identity localIdentity, LongSupplier clockSeconds) {
		this.context = VertxContext.ofCurrentOrNew(Objects.requireNonNull(vertx, "vertx"));
		this.node = Objects.requireNonNull(node, "node");
		this.localIdentity = Objects.requireNonNull(localIdentity, "localIdentity");
		this.clockSeconds = Objects.requireNonNull(clockSeconds, "clockSeconds");
	}

	private static Vertx unwrapVertx(Node node) {
		Objects.requireNonNull(node, "node");
		return node.unwrap(Vertx.class).orElseThrow(() -> new IllegalArgumentException(
				"Node does not expose a Vertx instance; use DhtSignalingChannel(Vertx, Node, Identity)"));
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
		byte[] nonce = Arrays.copyOf(nonceSha.digest(), Value.NONCE_BYTES);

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
	 * Cancelling the returned future only stops the caller's wait. Use {@link #unsubscribePeer(Id)}
	 * to cancel the DHT subscription.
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
		return ContextualFuture.ofCaller(context.callOnContext(() -> subscribePeerInternal(remotePeerId)));
	}

	private Future<Void> subscribePeerInternal(Id remotePeerId) {
		if (closed) {
			return context.failedFuture(new ChannelException(
					ChannelException.ErrorCode.CLOSED, "DhtSignalingChannel is closed"));
		}

		InboundSlot slot = subscriptions.get(remotePeerId);
		if (slot == null || slot.future.failed()) {
			int knownSeq = slot != null ? slot.forceCancel() : -1;
			slot = new InboundSlot(context.promise(), knownSeq);
			subscriptions.put(remotePeerId, slot);
			slot.startSubscription(remotePeerId);
		}

		return slot.future.mapEmpty();
	}

	/**
	 * Cancels the DHT subscription for {@code remotePeerId}, if active.
	 *
	 * @param remotePeerId remote peer id
	 */
	public void unsubscribePeer(Id remotePeerId) {
		Objects.requireNonNull(remotePeerId, "remotePeerId");
		context.runOnContext(() -> {
			InboundSlot slot = subscriptions.get(remotePeerId);
			if (slot != null) {
				CancellationException cause = new CancellationException();
				// Publish the watermark before settling the promise, which may run a retry inline.
				subscriptions.put(remotePeerId, new InboundSlot(context.failedFuture(cause), slot.highestSeq));
				slot.forceCancel(cause);
			}
		});
	}

	/**
	 * Clears the cached inbound sequence watermark for {@code remotePeerId}, allowing a subsequent
	 * {@link #subscribePeer(Id)} call to accept a new slot generation starting from sequence {@code 0}.
	 *
	 * @param remotePeerId remote peer id
	 */
	public void resetInboundSequence(Id remotePeerId) {
		Objects.requireNonNull(remotePeerId, "remotePeerId");
		context.runOnContext(() -> {
			InboundSlot slot = subscriptions.get(remotePeerId);
			if (slot == null) {
				return;
			}
			if (slot.future.failed()) {
				subscriptions.remove(remotePeerId);
			} else {
				slot.resetSequence();
			}
		});
	}

	@Override
	public CompletableFuture<Void> send(Id remotePeerId, SignalMessage message) {
		Objects.requireNonNull(remotePeerId, "remotePeerId");
		Objects.requireNonNull(message, "message");
		if (closed) {
			return ContextualFuture.failedFuture(new ChannelException(
					ChannelException.ErrorCode.CLOSED, "DhtSignalingChannel is closed"));
		}
		return ContextualFuture.ofCaller(context.callOnContext(() -> sendInternal(remotePeerId, message)));
	}

	private Future<Void> sendInternal(Id remotePeerId, SignalMessage message) {
		if (closed) {
			return context.failedFuture(new ChannelException(
					ChannelException.ErrorCode.CLOSED, "DhtSignalingChannel is closed"));
		}

		OutboundSlot slot = outboundSlots.get(remotePeerId);
		if (slot == null) {
			try {
				Signature.KeyPair slotKeyPair = deriveSlotKeyPair(
						localIdentity, remotePeerId, localIdentity.getId(), remotePeerId);
				slot = new OutboundSlot(remotePeerId, new CryptoIdentity(slotKeyPair));
				outboundSlots.put(remotePeerId, slot);
				slot.seedSlotSequence();
			} catch (ChannelException e) {
				return context.failedFuture(e);
			} catch (RuntimeException e) {
				return context.failedFuture(new ChannelException(
						ChannelException.ErrorCode.SIGNALING_ERROR,
						"Failed to initialize DHT signaling slot for peer " + remotePeerId, e));
			}
		}

		return slot.send(message);
	}

	private int currentEpochSequenceFloor() {
		long delta = clockSeconds.getAsLong() - SEQUENCE_EPOCH_SECONDS;
		if (delta <= 0L) {
			return 0;
		}
		return (int) Math.min(delta, Integer.MAX_VALUE - 65_536L);
	}

	@Override
	public AutoCloseable onMessage(BiConsumer<Id, SignalMessage> listener) {
		Objects.requireNonNull(listener, "listener");
		context.runOnContext(() -> {
			if (!closed) {
				listeners.add(listener);
			}
		});
		return () -> context.runOnContext(() -> listeners.remove(listener));
	}

	@Override
	public void close() {
		closed = true;
		context.runOnContext(() -> {
			ChannelException closedErr = new ChannelException(
					ChannelException.ErrorCode.CLOSED, "DhtSignalingChannel is closed");
			List<InboundSlot> slots = new ArrayList<>(subscriptions.values());
			subscriptions.clear();
			outboundSlots.clear();
			listeners.clear();
			for (InboundSlot slot : slots) {
				slot.forceCancel(closedErr);
			}
		});
	}

	void runOnContext(Runnable action) {
		context.runOnContext(action);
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

	private final class InboundSlot {
		private final @Nullable Promise<Subscription> promise;
		private final Future<Subscription> future;
		private int highestSeq;
		private boolean cancelled;

		InboundSlot(Promise<Subscription> promise, int highestSeq) {
			this.promise = Objects.requireNonNull(promise, "promise");
			this.future = promise.future();
			this.highestSeq = highestSeq;
		}

		InboundSlot(Future<Subscription> failedFuture, int highestSeq) {
			this.promise = null;
			this.future = Objects.requireNonNull(failedFuture, "failedFuture");
			this.highestSeq = highestSeq;
			this.cancelled = true;
		}

		private void startSubscription(Id remotePeerId) {
			if (closed) {
				forceCancel(new ChannelException(
						ChannelException.ErrorCode.CLOSED, "DhtSignalingChannel is closed"));
				return;
			}
			if (cancelled) {
				forceCancel();
				return;
			}

			try {
				int knownSeq = highestSeq;
				Signature.KeyPair inboundSlot = deriveSlotKeyPair(
						localIdentity, remotePeerId, remotePeerId, localIdentity.getId());
				Id slotId = Id.of(inboundSlot.publicKey().bytes());

				node.subscribeValue(slotId, knownSeq,
								value -> context.runOnContext(() -> onInboundValue(remotePeerId, value)))
						.whenComplete((sub, err) -> context.runOnContext(() -> {
							if (err != null) {
								fail(err);
								return;
							}
							complete(sub);
						}));
			} catch (ChannelException | RuntimeException | Error e) {
				fail(e);
				if (e instanceof Error ee) {
					throw ee;
				}
			}
		}

		int cancel() {
			boolean firstCancellation = !cancelled;
			cancelled = true;
			if (firstCancellation) {
				future.onSuccess(Subscription::cancel);
			}
			return highestSeq;
		}

		int forceCancel() {
			return forceCancel(new CancellationException());
		}

		int forceCancel(Throwable cause) {
			// Arrange cleanup if setup succeeds while cancellation or close is settling the promise.
			int sequence = cancel();
			if (promise != null) {
				promise.tryFail(cause);
			}
			return sequence;
		}

		void complete(Subscription sub) {
			if (closed) {
				sub.cancel();
				fail(new ChannelException(ChannelException.ErrorCode.CLOSED, "DhtSignalingChannel is closed"));
				return;
			}
			if (cancelled) {
				sub.cancel();
				fail(new CancellationException());
				return;
			}
			if (promise == null || !promise.tryComplete(sub)) {
				sub.cancel();
			}
		}

		void fail(Throwable cause) {
			if (cause instanceof CancellationException) {
				cancel();
			}
			if (promise != null) {
				promise.tryFail(cause);
			}
		}

		void resetSequence() {
			highestSeq = -1;
		}

		private void onInboundValue(Id remotePeerId, Value value) {
			if (closed || cancelled || !value.isEncrypted()) {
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

			// Re-check closed/cancelled in case decrypt() triggered a re-entrant unsubscribe or close.
			if (closed || cancelled) {
				return;
			}

			int seq = value.getSequenceNumber();
			if (seq <= highestSeq) {
				log.debug("Ignoring stale or duplicate DHT signaling value from {} (seq={})", remotePeerId, seq);
				return;
			}
			highestSeq = seq;

			for (BiConsumer<Id, SignalMessage> listener : new ArrayList<>(listeners)) {
				try {
					listener.accept(remotePeerId, message);
				} catch (RuntimeException e) {
					log.warn("Signaling listener threw exception for peer {}", remotePeerId, e);
				}
			}
		}
	}

	private final class OutboundSlot {
		private final Id remotePeerId;
		private final Identity identity;
		private final Promise<Void> seedPromise = context.promise();
		private int nextSequence;
		private Future<Void> sendChain = seedPromise.future();
		private @Nullable SignalMessage baseSessionMessage;
		private final Set<SignalCandidate> accumulatedCandidates = new LinkedHashSet<>();
		private boolean endOfCandidates;

		OutboundSlot(Id remotePeerId, Identity identity) {
			this.remotePeerId = remotePeerId;
			this.identity = identity;
			this.nextSequence = currentEpochSequenceFloor();
		}

		private void seedSlotSequence() {
			try {
				node.findValue(identity.getId()).whenComplete((opt, err) -> context.runOnContext(() -> {
					try {
						if (err != null) {
							log.debug("Initial DHT sequence lookup for slot {} failed (using epoch floor): {}",
									identity.getId(), err.getMessage());
							return;
						}
						if (opt != null && opt.isPresent()) {
							int existingSeq = opt.get().getSequenceNumber();
							int floor = currentEpochSequenceFloor();
							int candidate = Math.max(floor, existingSeq + 1);
							if (candidate > nextSequence) {
								nextSequence = candidate;
							}
						}
					} finally {
						seedPromise.tryComplete();
					}
				}));
			} catch (RuntimeException e) {
				log.warn("Initial DHT sequence lookup threw for slot {} (using epoch floor): {}",
						identity.getId(), e.getMessage());
				seedPromise.tryComplete();
			}
		}

		private boolean unacceptable(SignalMessage incoming) {
			return baseSessionMessage != null && !Objects.equals(baseSessionMessage.getSessionId(), incoming.getSessionId());
		}

		private @Nullable SignalMessage mergeForSnapshot(SignalMessage incoming) {
			if (incoming.getType() == SignalType.CLOSE) {
				if (unacceptable(incoming)) {
					// Do not let a late CLOSE for an older session clobber a newer active session's slot.
					return null;
				}
				baseSessionMessage = null;
				accumulatedCandidates.clear();
				endOfCandidates = false;
				return incoming;
			}
			if (incoming.getType() == SignalType.OFFER || incoming.getType() == SignalType.ANSWER) {
				baseSessionMessage = incoming;
				accumulatedCandidates.clear();
				accumulatedCandidates.addAll(incoming.getCandidates());
				endOfCandidates = incoming.isEndOfCandidates();
				return incoming;
			}

			// CANDIDATES update: coalesce with active OFFER/ANSWER snapshot so overwrite keeps credentials+candidates.
			if (unacceptable(incoming)) {
				// Ignore late trickle candidates belonging to a superseded session.
				return null;
			}
			if (baseSessionMessage != null) {
				accumulatedCandidates.addAll(incoming.getCandidates());
				endOfCandidates = endOfCandidates || incoming.isEndOfCandidates();
				SignalMessage.Builder b = SignalMessage.builder(baseSessionMessage.getType(), baseSessionMessage.getSessionId())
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

		Future<Void> send(SignalMessage message) {
			Future<Void> prev = sendChain;
			sendChain = prev.transform((ignored, err) -> context.succeededFuture())
					.compose(v -> {
						if (closed) {
							return context.failedFuture(new ChannelException(
									ChannelException.ErrorCode.CLOSED, "DhtSignalingChannel is closed"));
						}
						Future<Void> subReady = (message.getType() == SignalType.CLOSE)
								? context.succeededFuture()
								: subscribePeerInternal(remotePeerId);
						return subReady.compose(vv -> {
							if (closed) {
								return context.failedFuture(new ChannelException(
										ChannelException.ErrorCode.CLOSED, "DhtSignalingChannel is closed"));
							}

							SignalMessage snapshot = mergeForSnapshot(message);
							if (snapshot == null) {
								return context.succeededFuture();
							}
							byte[] encoded;
							try {
								encoded = encodeFittingBudget(snapshot);
							} catch (ChannelException e) {
								return context.failedFuture(e);
							}
							int floor = currentEpochSequenceFloor();
							if (floor > nextSequence) {
								nextSequence = floor;
							}
							int seq = nextSequence++;
							Value value = Value.encryptedBuilder()
									.identity(identity)
									.recipient(remotePeerId)
									.sequenceNumber(seq)
									.data(encoded)
									.build();

							return context.toFuture(node.storeValue(value)).compose(result -> {
								if (!result.isAnnounced()) {
									return context.failedFuture(new ChannelException(
											ChannelException.ErrorCode.SIGNALING_ERROR,
											"DHT signaling value was not announced to any node (status="
													+ result.status() + ")"));
								}
								return context.succeededFuture();
							});
						});
					});
			return sendChain;
		}
	}
}
