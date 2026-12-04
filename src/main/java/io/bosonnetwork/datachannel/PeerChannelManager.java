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

import java.security.SecureRandom;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Deque;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BiFunction;

import io.vertx.core.Vertx;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import io.bosonnetwork.Id;
import io.bosonnetwork.crypto.Signature;

/**
 * Coordinates outbound and inbound {@link PeerChannel} sessions over a {@link SignalingChannel},
 * including deterministic simultaneous-open glare resolution.
 */
public final class PeerChannelManager implements AutoCloseable {
	private static final Logger log = LoggerFactory.getLogger(PeerChannelManager.class);
	private static final SecureRandom RANDOM = new SecureRandom();

	private final Vertx vertx;
	private final Id localPeerId;
	private final Signature.@Nullable PrivateKey identityPrivateKey;
	private final SignalingChannel signaling;
	private final IceServerProvider iceServerProvider;
	private final PeerChannelConfig config;
	private final @Nullable BiFunction<Id, SignalMessage, @Nullable PeerChannelListener> incomingHandler;

	private final Map<SessionKey, PeerChannel> channelsBySession = new ConcurrentHashMap<>();
	private final Map<SessionKey, AdmittingOffer> admittingOffers = new ConcurrentHashMap<>();
	private final Map<Id, PeerNegotiationState> negotiationsByPeer = new ConcurrentHashMap<>();
	private final Object negotiationLock = new Object();
	private final AutoCloseable signalingSubscription;
	private volatile boolean closed;

	private PeerChannelManager(Builder builder) {
		this.vertx = builder.vertx;
		this.localPeerId = builder.localPeerId;
		this.identityPrivateKey = builder.identityPrivateKey;
		this.signaling = builder.signaling;
		this.iceServerProvider = builder.iceServerProvider;
		this.config = builder.config;
		this.incomingHandler = builder.incomingHandler;

		if (this.config.isRequireIdentityBinding() && this.identityPrivateKey == null) {
			log.warn("PeerChannelConfig.requireIdentityBinding is enabled, but no identityPrivateKey was "
					+ "configured; remote peers requiring identity binding will reject our TLS certificate");
		}

		this.signalingSubscription = this.signaling.onMessage(this::onSignalReceived);
	}

	/**
	 * Starts building a {@link PeerChannelManager}.
	 *
	 * @param vertx       Vert.x instance
	 * @param localPeerId local Boson peer ID
	 * @param signaling   signaling transport for exchanging offers, answers, and candidates
	 * @return a new builder
	 */
	public static Builder builder(Vertx vertx, Id localPeerId, SignalingChannel signaling) {
		return new Builder(vertx, localPeerId, signaling);
	}

	/** @return local Boson peer ID */
	public Id getLocalPeerId() {
		return localPeerId;
	}

	/** @return default channel configuration */
	public PeerChannelConfig getConfig() {
		return config;
	}

	/**
	 * Opens a new {@link PeerChannel} to {@code remotePeerId} and returns a future that completes
	 * once the channel reaches {@link ChannelState#CONNECTED}.
	 *
	 * <p>If both peers initiate an offer simultaneously (glare), deterministic comparison of
	 * {@code (tieBreaker, peerId)} keeps one peer as offerer and transparently transitions the
	 * other to answerer using the same {@code listener}, so both callers' futures complete with a
	 * connected channel.
	 *
	 * @param remotePeerId target Boson peer ID
	 * @param listener     lifecycle, stream, and datagram listener for the channel
	 * @return a future completing with the connected {@link PeerChannel}
	 */
	public CompletableFuture<PeerChannel> openChannel(Id remotePeerId, PeerChannelListener listener) {
		Objects.requireNonNull(remotePeerId, "remotePeerId");
		Objects.requireNonNull(listener, "listener");
		if (closed) {
			return CompletableFuture.failedFuture(
					new ChannelException(ChannelException.ErrorCode.CLOSED, "PeerChannelManager is closed"));
		}

		CompletableFuture<PeerChannel> result = new CompletableFuture<>();
		PendingOutbound pending = new PendingOutbound(remotePeerId, listener, result);

		boolean startNow;
		synchronized (negotiationLock) {
			if (closed) {
				result.completeExceptionally(
						new ChannelException(ChannelException.ErrorCode.CLOSED, "PeerChannelManager is closed"));
				return result;
			}
			PeerNegotiationState state = negotiationsByPeer.computeIfAbsent(
					remotePeerId, k -> new PeerNegotiationState());
			state.outboundQueue.addLast(pending);
			startNow = !state.outboundActive && !state.inboundActive;
			if (startNow) {
				state.outboundActive = true;
			}
		}

		if (startNow) {
			driveOutboundNegotiation(remotePeerId, pending);
		}
		return result;
	}

	private void driveOutboundNegotiation(Id remotePeerId, PendingOutbound first) {
		PendingOutbound current = first;
		while (current != null) {
			if (startSingleOutbound(current)) {
				return;
			}
			PromotedInbound nextInbound = null;
			synchronized (negotiationLock) {
				PeerNegotiationState state = negotiationsByPeer.get(remotePeerId);
				if (state == null) {
					return;
				}
				boolean wasHead = state.outboundQueue.peekFirst() == current;
				state.outboundQueue.remove(current);
				if (wasHead) {
					state.outboundActive = false;
				}
				current = null;
				if (!closed && !state.outboundActive && !state.inboundActive) {
					nextInbound = promoteNextInboundLocked(state);
					if (nextInbound == null) {
						if (!state.outboundQueue.isEmpty()) {
							state.outboundActive = true;
							current = state.outboundQueue.peekFirst();
						} else {
							negotiationsByPeer.remove(remotePeerId);
						}
					}
				} else if (!state.outboundActive && !state.inboundActive
						&& state.outboundQueue.isEmpty() && state.inboundQueue.isEmpty()) {
					negotiationsByPeer.remove(remotePeerId);
				}
			}
			if (nextInbound != null) {
				driveInboundNegotiation(nextInbound);
				return;
			}
		}
	}

	private boolean startSingleOutbound(PendingOutbound pending) {
		if (closed) {
			if (pending.claimed.compareAndSet(false, true)) {
				pending.result.completeExceptionally(
						new ChannelException(ChannelException.ErrorCode.CLOSED, "PeerChannelManager is closed"));
			}
			return false;
		}

		SessionKey key = null;
		PeerChannel channel = null;
		try {
			byte[] sessionId = new byte[SignalMessage.SESSION_ID_BYTES];
			RANDOM.nextBytes(sessionId);
			// Use a non-zero 63-bit unsigned value so CBOR always encodes Major Type 0 (u64-compatible).
			long tieBreaker = RANDOM.nextLong() & Long.MAX_VALUE;
			if (tieBreaker == 0L) {
				tieBreaker = 1L;
			}

			SessionKey sessionKey = new SessionKey(sessionId);
			key = sessionKey;
			PeerChannel created = new PeerChannel(
					vertx, localPeerId, pending.remotePeerId, sessionId,
					true, tieBreaker, identityPrivateKey, config,
					signaling, iceServerProvider, pending.listener,
					ch -> channelsBySession.remove(sessionKey, ch));
			channel = created;

			synchronized (negotiationLock) {
				if (closed) {
					created.disposeUnusedSilently();
					if (pending.claimed.compareAndSet(false, true)) {
						pending.result.completeExceptionally(
								new ChannelException(ChannelException.ErrorCode.CLOSED, "PeerChannelManager is closed"));
					}
					return false;
				}
				PeerNegotiationState state = negotiationsByPeer.get(pending.remotePeerId);
				if (state != null && state.inboundActive) {
					// An inbound offer reserved the peer while we were generating the cert;
					// silently discard the unused instance and defer until finishInboundNegotiation().
					created.disposeUnusedSilently();
					state.outboundActive = false;
					return true;
				}
				pending.channel = created;
			}

			channelsBySession.put(sessionKey, created);
			if (closed) {
				channelsBySession.remove(sessionKey, created);
				created.disposeUnusedSilently();
				if (pending.claimed.compareAndSet(false, true)) {
					pending.result.completeExceptionally(
							new ChannelException(ChannelException.ErrorCode.CLOSED, "PeerChannelManager is closed"));
				}
				return false;
			}

			created.ready().whenComplete((ch, err) -> {
				if (!pending.claimed.compareAndSet(false, true)) {
					// Glare handler has already claimed result and chained the replacement answerer channel.
					return;
				}
				try {
					if (err != null) {
						pending.result.completeExceptionally(err);
					} else {
						pending.result.complete(ch);
					}
				} finally {
					finishPendingOutbound(pending);
				}
			});

			created.startOfferer();
			return true;
		} catch (ChannelException | RuntimeException | Error t) {
			if (key != null && channel != null) {
				channelsBySession.remove(key, channel);
				channel.disposeUnusedSilently();
			}
			if (pending.claimed.compareAndSet(false, true)) {
				pending.result.completeExceptionally(t);
			}
			if (t instanceof Error) {
				synchronized (negotiationLock) {
					PeerNegotiationState state = negotiationsByPeer.get(pending.remotePeerId);
					if (state != null) {
						boolean wasHead = state.outboundQueue.peekFirst() == pending;
						state.outboundQueue.remove(pending);
						if (wasHead) {
							state.outboundActive = false;
						}
						if (!state.outboundActive && !state.inboundActive
								&& state.outboundQueue.isEmpty() && state.inboundQueue.isEmpty()) {
							negotiationsByPeer.remove(pending.remotePeerId);
						}
					}
				}
				throw (Error) t;
			}
			return false;
		}
	}

	/**
	 * Returns a snapshot of currently tracked active or negotiating channels.
	 *
	 * @return list of active channels
	 */
	public List<PeerChannel> getActiveChannels() {
		return new ArrayList<>(channelsBySession.values());
	}

	private void onSignalReceived(Id fromPeerId, SignalMessage msg) {
		if (closed) {
			return;
		}
		SessionKey key = new SessionKey(msg.getSessionId());
		if (msg.getType() == SignalType.OFFER) {
			handleIncomingOffer(fromPeerId, key, msg);
			return;
		}

		PeerChannel existing = channelsBySession.get(key);
		if (existing == null) {
			if (bufferForAdmittingSession(fromPeerId, key, msg)) {
				return;
			}
			if (updateQueuedInboundOffer(fromPeerId, key, msg)) {
				return;
			}
			// Re-check in case the session moved from inboundQueue -> admittingOffers -> channelsBySession.
			if (bufferForAdmittingSession(fromPeerId, key, msg)) {
				return;
			}
			existing = channelsBySession.get(key);
			if (existing == null) {
				log.debug("Dropping {} from {} for unknown session", msg.getType(), fromPeerId);
				return;
			}
		}
		if (!existing.getRemotePeerId().equals(fromPeerId)) {
			log.warn("Ignoring {} from unexpected peer {} (expected {})",
					msg.getType(), fromPeerId, existing.getRemotePeerId());
			return;
		}
		existing.handleSignal(msg);
	}

	private void handleIncomingOffer(Id fromPeerId, SessionKey key, SignalMessage offer) {
		PeerChannel existingSameSession = channelsBySession.get(key);
		if (existingSameSession != null) {
			// Retransmitted or snapshot-updated OFFER for an already accepted session: forward candidates.
			if (existingSameSession.getRemotePeerId().equals(fromPeerId)) {
				forwardOfferCandidates(existingSameSession, offer);
			}
			return;
		}

		if (isStaleOffer(offer)) {
			log.debug("Ignoring stale incoming OFFER from {} (createdAt={})", fromPeerId, offer.getCreatedAt());
			return;
		}

		PeerChannel forwardTo = null;
		AdmittingOffer mine = null;
		GlareResolution glare = null;
		synchronized (negotiationLock) {
			if (closed) {
				return;
			}
			PeerChannel existing = channelsBySession.get(key);
			if (existing != null) {
				if (existing.getRemotePeerId().equals(fromPeerId)) {
					forwardTo = existing;
				}
			} else {
				AdmittingOffer existingAdmitting = admittingOffers.get(key);
				if (existingAdmitting != null) {
					if (bufferIntoAdmitting(existingAdmitting, fromPeerId, offer)) {
						return;
					}
					admittingOffers.remove(key, existingAdmitting);
					existing = channelsBySession.get(key);
					if (existing != null) {
						if (existing.getRemotePeerId().equals(fromPeerId)) {
							forwardTo = existing;
						}
					}
				}
				if (forwardTo == null) {
					PeerNegotiationState existingState = negotiationsByPeer.get(fromPeerId);
					if (existingState != null) {
						for (QueuedInboundOffer queued : existingState.inboundQueue) {
							if (queued.key.equals(key)) {
								queued.mergeCandidates(offer);
								return;
							}
						}
					}
					PeerNegotiationState state = existingState != null
							? existingState
							: negotiationsByPeer.computeIfAbsent(fromPeerId, k -> new PeerNegotiationState());
					glare = resolveGlareOrReserveInboundLocked(state, fromPeerId, key, offer);
					if (!glare.localWon && !glare.deferred) {
						// Only claim admittingOffers when actually admitting now; deferred offers go
						// straight into inboundQueue under negotiationLock with zero handoff gap.
						mine = new AdmittingOffer(fromPeerId);
						admittingOffers.put(key, mine);
					}
				}
			}
		}

		if (forwardTo != null) {
			forwardOfferCandidates(forwardTo, offer);
			return;
		}
		if (glare == null || mine == null) {
			if (glare != null && glare.localWon) {
				log.debug("Glare with {}: local offer wins; ignoring remote offer", fromPeerId);
			} else if (glare != null && glare.deferred) {
				log.debug("Deferring incoming OFFER from {} behind active negotiation", fromPeerId);
			}
			return;
		}

		boolean inboundReserved = false;
		boolean inboundHandedOff = false;
		try {
			if (glare.yieldedOutbound != null) {
				PendingOutbound outbound = glare.yieldedOutbound;
				PeerChannel localOfferChannel = outbound.channel;
				log.debug("Glare with {}: remote offer wins; switching to answerer", fromPeerId);
				if (localOfferChannel != null) {
					localOfferChannel.yieldSilentlyForGlare();
				}
				PeerChannel answerer;
				try {
					answerer = acceptOfferWithListener(fromPeerId, key, offer, outbound.listener);
				} catch (ChannelException | RuntimeException e) {
					try {
						outbound.result.completeExceptionally(e);
					} finally {
						finishPendingOutbound(outbound);
					}
					return;
				}
				if (answerer == null) {
					try {
						outbound.result.completeExceptionally(
								new ChannelException(ChannelException.ErrorCode.CLOSED, "PeerChannelManager is closed"));
					} finally {
						finishPendingOutbound(outbound);
					}
					return;
				}
				answerer.ready().whenComplete((ch, err) -> {
					try {
						if (err != null) {
							outbound.result.completeExceptionally(err);
						} else {
							outbound.result.complete(ch);
						}
					} finally {
						finishPendingOutbound(outbound);
					}
				});
				return;
			}

			inboundReserved = true;
			inboundHandedOff = admitReservedInboundOffer(fromPeerId, key, offer, mine);
		} finally {
			finishAdmittingOffer(fromPeerId, key, mine);
			if (inboundReserved && !inboundHandedOff) {
				finishInboundNegotiation(fromPeerId);
			}
		}
	}

	private boolean bufferForAdmittingSession(Id fromPeerId, SessionKey key, SignalMessage msg) {
		AdmittingOffer admitting = admittingOffers.get(key);
		if (admitting == null) {
			return false;
		}
		return bufferIntoAdmitting(admitting, fromPeerId, msg);
	}

	private static boolean bufferIntoAdmitting(AdmittingOffer admitting, Id fromPeerId, SignalMessage msg) {
		synchronized (admitting) {
			if (!admitting.peerId.equals(fromPeerId)) {
				return true;
			}
			if (admitting.done) {
				return false;
			}
			if (msg.getType() == SignalType.CLOSE) {
				admitting.closed = true;
			}
			admitting.deferred.add(msg);
			return true;
		}
	}

	private void finishAdmittingOffer(Id fromPeerId, SessionKey key, AdmittingOffer admitting) {
		List<SignalMessage> extra;
		synchronized (admitting) {
			if (admitting.done) {
				return;
			}
			admitting.done = true;
			admittingOffers.remove(key, admitting);
			extra = admitting.deferred.isEmpty() ? List.of() : new ArrayList<>(admitting.deferred);
		}
		if (extra.isEmpty()) {
			return;
		}
		PeerChannel admitted = channelsBySession.get(key);
		if (admitted != null && admitted.getRemotePeerId().equals(fromPeerId)) {
			for (SignalMessage sig : extra) {
				if (sig.getType() == SignalType.OFFER) {
					forwardOfferCandidates(admitted, sig);
				} else {
					admitted.handleSignal(sig);
				}
			}
		}
	}

	private static void forwardOfferCandidates(PeerChannel channel, SignalMessage offer) {
		channel.handleSignal(SignalMessage.builder(SignalType.CANDIDATES, offer.getSessionId())
				.candidates(offer.getCandidates())
				.endOfCandidates(offer.isEndOfCandidates())
				.build());
	}

	private boolean isStaleOffer(SignalMessage offer) {
		long createdAt = offer.getCreatedAt();
		long maxAgeSeconds = config.getMaxOfferAge().toSeconds();
		if (createdAt <= 0L || maxAgeSeconds <= 0L) {
			return false;
		}
		long nowSeconds = System.currentTimeMillis() / 1000L;
		return (nowSeconds - createdAt) > maxAgeSeconds;
	}

	private @Nullable PeerChannel acceptOfferWithListener(Id fromPeerId, SessionKey key,
			SignalMessage offer, PeerChannelListener listener) throws ChannelException {
		PeerChannel answerer = new PeerChannel(
				vertx, localPeerId, fromPeerId, offer.getSessionId(),
				false, 0L, identityPrivateKey, config,
				signaling, iceServerProvider, listener,
				ch -> channelsBySession.remove(key, ch));
		PeerChannel existing = channelsBySession.putIfAbsent(key, answerer);
		if (existing != null) {
			answerer.disposeUnusedSilently();
			if (existing.getRemotePeerId().equals(fromPeerId)) {
				forwardOfferCandidates(existing, offer);
			}
			return null;
		}
		if (closed) {
			channelsBySession.remove(key, answerer);
			answerer.disposeUnusedSilently();
			return null;
		}
		answerer.startAnswerer(offer);
		return answerer;
	}

	private void sendRejectionClose(Id fromPeerId, byte[] sessionId) {
		try {
			signaling.send(fromPeerId, SignalMessage.builder(SignalType.CLOSE, sessionId)
					.reasonCode(1)
					.build())
					.exceptionally(err -> null);
		} catch (RuntimeException e) {
			log.debug("Failed to send rejection CLOSE to {}: {}", fromPeerId, e.getMessage());
		}
	}

	private boolean admitReservedInboundOffer(Id fromPeerId, SessionKey key,
			SignalMessage offer, AdmittingOffer admitting) {
		if (closed || isStaleOffer(offer)) {
			return false;
		}
		if (channelsBySession.containsKey(key)) {
			return false;
		}
		if (incomingHandler == null) {
			log.debug("Rejecting incoming OFFER from {}: no incoming channel handler configured", fromPeerId);
			sendRejectionClose(fromPeerId, offer.getSessionId());
			return false;
		}

		PeerChannelListener listener;
		try {
			listener = incomingHandler.apply(fromPeerId, offer);
		} catch (RuntimeException e) {
			log.warn("Incoming channel handler threw for peer {}", fromPeerId, e);
			listener = null;
		}
		if (listener == null) {
			sendRejectionClose(fromPeerId, offer.getSessionId());
			return false;
		}

		boolean canceledDuringHandler;
		synchronized (admitting) {
			canceledDuringHandler = admitting.closed;
		}
		if (canceledDuringHandler) {
			log.debug("Inbound OFFER from {} was canceled by CLOSE during admission", fromPeerId);
			return false;
		}

		PeerChannel answerer;
		try {
			answerer = acceptOfferWithListener(fromPeerId, key, offer, listener);
		} catch (ChannelException | RuntimeException e) {
			log.warn("Failed to start answerer channel for peer {}", fromPeerId, e);
			return false;
		}
		if (answerer != null) {
			answerer.ready().whenComplete((ch, err) -> finishInboundNegotiation(fromPeerId));
			return true;
		}
		return false;
	}

	private @Nullable PromotedInbound promoteNextInboundLocked(PeerNegotiationState state) {
		while (!state.inboundQueue.isEmpty()) {
			QueuedInboundOffer queued = state.inboundQueue.peekFirst();
			if (queued == null) {
				return null;
			}
			AdmittingOffer admitting = new AdmittingOffer(queued.fromPeerId);
			AdmittingOffer existing = admittingOffers.putIfAbsent(queued.key, admitting);
			if (existing == null) {
				state.inboundQueue.pollFirst();
				state.inboundActive = true;
				return new PromotedInbound(queued, admitting);
			}
			// Another thread is currently admitting this exact SessionKey: transfer any accumulated
			// candidates and endOfCandidates from the queued entry into that admission so none are lost.
			if (bufferIntoAdmitting(existing, queued.fromPeerId, queued.offer)) {
				state.inboundQueue.pollFirst();
			} else {
				// The colliding AdmittingOffer just finished; remove stale mapping and retry promotion.
				admittingOffers.remove(queued.key, existing);
			}
		}
		return null;
	}

	private void driveInboundNegotiation(PromotedInbound first) {
		PromotedInbound current = first;
		while (current != null) {
			boolean handedOff = false;
			try {
				handedOff = admitReservedInboundOffer(
						current.queued.fromPeerId, current.queued.key, current.queued.offer, current.admitting);
			} catch (RuntimeException e) {
				log.warn("Unexpected error admitting queued offer from {}", current.queued.fromPeerId, e);
			} finally {
				finishAdmittingOffer(current.queued.fromPeerId, current.queued.key, current.admitting);
			}
			if (handedOff) {
				return;
			}
			Id peerId = current.queued.fromPeerId;
			PendingOutbound nextOutbound = null;
			synchronized (negotiationLock) {
				PeerNegotiationState state = negotiationsByPeer.get(peerId);
				if (state == null) {
					return;
				}
				state.inboundActive = false;
				current = null;
				if (!closed && !state.outboundActive) {
					current = promoteNextInboundLocked(state);
					if (current == null) {
						if (!state.outboundQueue.isEmpty()) {
							state.outboundActive = true;
							nextOutbound = state.outboundQueue.peekFirst();
						} else {
							negotiationsByPeer.remove(peerId);
						}
					}
				} else if (!state.outboundActive && !state.inboundActive
						&& state.outboundQueue.isEmpty() && state.inboundQueue.isEmpty()) {
					negotiationsByPeer.remove(peerId);
				}
			}
			if (nextOutbound != null) {
				driveOutboundNegotiation(peerId, nextOutbound);
				return;
			}
		}
	}

	private void finishPendingOutbound(PendingOutbound pending) {
		PromotedInbound nextInbound = null;
		PendingOutbound nextOutbound = null;
		synchronized (negotiationLock) {
			PeerNegotiationState state = negotiationsByPeer.get(pending.remotePeerId);
			if (state == null) {
				return;
			}
			boolean wasHead = state.outboundQueue.peekFirst() == pending;
			state.outboundQueue.remove(pending);
			if (wasHead) {
				state.outboundActive = false;
			}
			if (!closed && !state.outboundActive && !state.inboundActive) {
				nextInbound = promoteNextInboundLocked(state);
				if (nextInbound == null) {
					if (!state.outboundQueue.isEmpty()) {
						state.outboundActive = true;
						nextOutbound = state.outboundQueue.peekFirst();
					} else {
						negotiationsByPeer.remove(pending.remotePeerId);
					}
				}
			} else if (!state.outboundActive && !state.inboundActive
					&& state.outboundQueue.isEmpty() && state.inboundQueue.isEmpty()) {
				negotiationsByPeer.remove(pending.remotePeerId);
			}
		}
		if (nextInbound != null) {
			driveInboundNegotiation(nextInbound);
		} else if (nextOutbound != null) {
			driveOutboundNegotiation(pending.remotePeerId, nextOutbound);
		}
	}

	private void finishInboundNegotiation(Id remotePeerId) {
		PromotedInbound nextInbound = null;
		PendingOutbound nextOutbound = null;
		synchronized (negotiationLock) {
			PeerNegotiationState state = negotiationsByPeer.get(remotePeerId);
			if (state == null) {
				return;
			}
			state.inboundActive = false;
			if (!closed && !state.outboundActive) {
				nextInbound = promoteNextInboundLocked(state);
				if (nextInbound == null) {
					if (!state.outboundQueue.isEmpty()) {
						state.outboundActive = true;
						nextOutbound = state.outboundQueue.peekFirst();
					} else {
						negotiationsByPeer.remove(remotePeerId);
					}
				}
			} else if (!state.outboundActive && !state.inboundActive
					&& state.outboundQueue.isEmpty() && state.inboundQueue.isEmpty()) {
				negotiationsByPeer.remove(remotePeerId);
			}
		}
		if (nextInbound != null) {
			driveInboundNegotiation(nextInbound);
		} else if (nextOutbound != null) {
			driveOutboundNegotiation(remotePeerId, nextOutbound);
		}
	}

	private boolean updateQueuedInboundOffer(Id fromPeerId, SessionKey key, SignalMessage msg) {
		synchronized (negotiationLock) {
			PeerNegotiationState state = negotiationsByPeer.get(fromPeerId);
			if (state == null || state.inboundQueue.isEmpty()) {
				return false;
			}
			for (QueuedInboundOffer queued : state.inboundQueue) {
				if (queued.key.equals(key)) {
					if (msg.getType() == SignalType.CLOSE) {
						state.inboundQueue.remove(queued);
						if (!state.inboundActive && !state.outboundActive
								&& state.inboundQueue.isEmpty() && state.outboundQueue.isEmpty()) {
							negotiationsByPeer.remove(fromPeerId);
						}
						return true;
					}
					if (msg.getType() == SignalType.OFFER || msg.getType() == SignalType.CANDIDATES) {
						queued.mergeCandidates(msg);
						return true;
					}
					return false;
				}
			}
			return false;
		}
	}

	private GlareResolution resolveGlareOrReserveInboundLocked(PeerNegotiationState state,
			Id remotePeerId, SessionKey key, SignalMessage offer) {
		if (state.outboundActive) {
			PendingOutbound head = state.outboundQueue.peekFirst();
			if (head != null && head.channel != null && !head.claimed.get()) {
				PeerChannel localOfferChannel = head.channel;
				if (localWinsGlare(localOfferChannel.getTieBreaker(), localPeerId,
						offer.getTieBreaker(), remotePeerId)) {
					return GlareResolution.LOCAL_WINS;
				}
				if (head.claimed.compareAndSet(false, true)) {
					// Keep head active until replacement answerer finishes negotiating so
					// queued opens and offers for the same peer remain serialized behind it.
					return new GlareResolution(false, false, head);
				}
			} else if (head != null && head.claimed.get()) {
				// Glare replacement answerer is currently negotiating; serialize this distinct offer.
				enqueueOrUpdateInboundOfferLocked(state, remotePeerId, key, offer);
				return GlareResolution.DEFERRED;
			}
		}
		if (state.inboundActive) {
			enqueueOrUpdateInboundOfferLocked(state, remotePeerId, key, offer);
			return GlareResolution.DEFERRED;
		}
		state.inboundActive = true;
		return GlareResolution.NONE;
	}

	private static void enqueueOrUpdateInboundOfferLocked(PeerNegotiationState state,
			Id fromPeerId, SessionKey key, SignalMessage offer) {
		for (QueuedInboundOffer existing : state.inboundQueue) {
			if (existing.key.equals(key)) {
				existing.mergeCandidates(offer);
				return;
			}
		}
		state.inboundQueue.addLast(new QueuedInboundOffer(fromPeerId, key, offer));
	}

	/**
	 * Deterministic glare tie-breaker: higher unsigned 64-bit tieBreaker wins; exact ties break by
	 * unsigned lexicographical comparison of peer ID bytes.
	 */
	static boolean localWinsGlare(long localTieBreaker, Id localId, long remoteTieBreaker, Id remoteId) {
		int cmp = Long.compareUnsigned(localTieBreaker, remoteTieBreaker);
		if (cmp != 0) {
			return cmp > 0;
		}
		return Arrays.compareUnsigned(localId.bytesUnsafe(), remoteId.bytesUnsafe()) > 0;
	}

	/**
	 * Closes all active channels managed by this manager.
	 *
	 * @return a future completing once all active channels have closed
	 */
	public CompletableFuture<Void> closeAll() {
		closed = true;
		try {
			signalingSubscription.close();
		} catch (Exception e) {
			log.debug("Error closing signaling subscription: {}", e.getMessage());
		}
		List<PendingOutbound> queuedOutbounds = new ArrayList<>();
		synchronized (negotiationLock) {
			for (PeerNegotiationState state : negotiationsByPeer.values()) {
				for (PendingOutbound pending : state.outboundQueue) {
					if (pending.channel == null && pending.claimed.compareAndSet(false, true)) {
						queuedOutbounds.add(pending);
					}
				}
			}
			negotiationsByPeer.clear();
		}
		for (PendingOutbound pending : queuedOutbounds) {
			pending.result.completeExceptionally(
					new ChannelException(ChannelException.ErrorCode.CLOSED, "PeerChannelManager is closed"));
		}
		List<CompletableFuture<Void>> futures = new ArrayList<>();
		for (PeerChannel ch : new ArrayList<>(channelsBySession.values())) {
			futures.add(ch.close(0L, "manager closed"));
		}
		return CompletableFuture.allOf(futures.toArray(new CompletableFuture<?>[0]));
	}

	@Override
	public void close() {
		closeAll();
	}

	private static final class PeerNegotiationState {
		boolean inboundActive;
		boolean outboundActive;
		final Deque<QueuedInboundOffer> inboundQueue = new ArrayDeque<>();
		final Deque<PendingOutbound> outboundQueue = new ArrayDeque<>();
	}

	private static final class QueuedInboundOffer {
		final Id fromPeerId;
		final SessionKey key;
		SignalMessage offer;

		QueuedInboundOffer(Id fromPeerId, SessionKey key, SignalMessage offer) {
			this.fromPeerId = fromPeerId;
			this.key = key;
			this.offer = offer;
		}

		void mergeCandidates(SignalMessage update) {
			List<SignalCandidate> merged = new ArrayList<>(offer.getCandidates());
			for (SignalCandidate c : update.getCandidates()) {
				if (!merged.contains(c)) {
					merged.add(c);
				}
			}
			SignalMessage.Builder b = SignalMessage.builder(offer.getType(), offer.getSessionId())
					.version(offer.getVersion())
					.candidates(merged)
					.endOfCandidates(offer.isEndOfCandidates() || update.isEndOfCandidates())
					.alpn(offer.getAlpn())
					.tieBreaker(offer.getTieBreaker())
					.createdAt(offer.getCreatedAt());
			if (offer.getIceUfrag() != null && offer.getIcePassword() != null) {
				b.iceCredentials(offer.getIceUfrag(), offer.getIcePassword());
			}
			if (offer.getCertFingerprint() != null) {
				b.certFingerprint(offer.getCertFingerprint());
			}
			this.offer = b.build();
		}
	}

	private static final class PendingOutbound {
		final Id remotePeerId;
		final PeerChannelListener listener;
		final CompletableFuture<PeerChannel> result;
		volatile @Nullable PeerChannel channel;
		final AtomicBoolean claimed = new AtomicBoolean();

		PendingOutbound(Id remotePeerId, PeerChannelListener listener, CompletableFuture<PeerChannel> result) {
			this.remotePeerId = remotePeerId;
			this.listener = listener;
			this.result = result;
		}
	}

	private static final class AdmittingOffer {
		final Id peerId;
		final List<SignalMessage> deferred = new ArrayList<>();
		boolean closed;
		boolean done;

		AdmittingOffer(Id peerId) {
			this.peerId = peerId;
		}
	}

	private static final class PromotedInbound {
		final QueuedInboundOffer queued;
		final AdmittingOffer admitting;

		PromotedInbound(QueuedInboundOffer queued, AdmittingOffer admitting) {
			this.queued = queued;
			this.admitting = admitting;
		}
	}

	private static final class GlareResolution {
		static final GlareResolution NONE = new GlareResolution(false, false, null);
		static final GlareResolution LOCAL_WINS = new GlareResolution(true, false, null);
		static final GlareResolution DEFERRED = new GlareResolution(false, true, null);

		final boolean localWon;
		final boolean deferred;
		final @Nullable PendingOutbound yieldedOutbound;

		GlareResolution(boolean localWon, boolean deferred, @Nullable PendingOutbound yieldedOutbound) {
			this.localWon = localWon;
			this.deferred = deferred;
			this.yieldedOutbound = yieldedOutbound;
		}
	}

	private static final class SessionKey {
		private final byte[] bytes;
		private final int hash;

		SessionKey(byte[] bytes) {
			this.bytes = bytes.clone();
			this.hash = Arrays.hashCode(this.bytes);
		}

		@Override
		public boolean equals(Object other) {
			if (this == other) {
				return true;
			}
			if (!(other instanceof SessionKey)) {
				return false;
			}
			return Arrays.equals(bytes, ((SessionKey) other).bytes);
		}

		@Override
		public int hashCode() {
			return hash;
		}
	}

	/** Builder for {@link PeerChannelManager}. */
	public static final class Builder {
		private final Vertx vertx;
		private final Id localPeerId;
		private final SignalingChannel signaling;
		private Signature.@Nullable PrivateKey identityPrivateKey;
		private IceServerProvider iceServerProvider = IceServerProvider.none();
		private PeerChannelConfig config = PeerChannelConfig.defaults();
		private @Nullable BiFunction<Id, SignalMessage, @Nullable PeerChannelListener> incomingHandler;

		private Builder(Vertx vertx, Id localPeerId, SignalingChannel signaling) {
			this.vertx = Objects.requireNonNull(vertx, "vertx");
			this.localPeerId = Objects.requireNonNull(localPeerId, "localPeerId");
			this.signaling = Objects.requireNonNull(signaling, "signaling");
		}

		/**
		 * Supplies the local Ed25519 identity private key used to embed a Boson identity binding
		 * inside each channel's ephemeral self-signed ECDSA P-256 TLS certificate.
		 *
		 * @param identityPrivateKey optional Ed25519 private key
		 * @return this builder
		 */
		public Builder identityPrivateKey(Signature.@Nullable PrivateKey identityPrivateKey) {
			this.identityPrivateKey = identityPrivateKey;
			return this;
		}

		/**
		 * Sets the STUN/TURN server provider (defaults to {@link IceServerProvider#none()}).
		 *
		 * @param provider ICE server provider
		 * @return this builder
		 */
		public Builder iceServerProvider(IceServerProvider provider) {
			this.iceServerProvider = Objects.requireNonNull(provider, "provider");
			return this;
		}

		/**
		 * Sets channel configuration (defaults to {@link PeerChannelConfig#defaults()}).
		 *
		 * @param config channel configuration
		 * @return this builder
		 */
		public Builder config(PeerChannelConfig config) {
			this.config = Objects.requireNonNull(config, "config");
			return this;
		}

		/**
		 * Registers the handler invoked for incoming channel offers. Returning a non-null
		 * {@link PeerChannelListener} accepts the channel; returning {@code null} rejects it.
		 *
		 * @param handler incoming offer handler
		 * @return this builder
		 */
		public Builder incomingHandler(
				@Nullable BiFunction<Id, SignalMessage, @Nullable PeerChannelListener> handler) {
			this.incomingHandler = handler;
			return this;
		}

		/**
		 * Builds the {@link PeerChannelManager} and registers its message listener on the
		 * {@link SignalingChannel}.
		 *
		 * @return a new manager instance
		 */
		public PeerChannelManager build() {
			return new PeerChannelManager(this);
		}
	}
}
