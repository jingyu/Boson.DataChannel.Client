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
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.BiFunction;
import java.util.function.Function;

import io.vertx.core.Context;
import io.vertx.core.Future;
import io.vertx.core.Promise;
import io.vertx.core.Vertx;
import io.vertx.core.internal.ContextInternal;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import io.bosonnetwork.Id;
import io.bosonnetwork.crypto.CryptoIdentity;
import io.bosonnetwork.crypto.Signature;
import io.bosonnetwork.vertx.ContextualFuture;

/**
 * Coordinates outbound and inbound {@link DataChannel} sessions over a {@link SignalingChannel},
 * including deterministic simultaneous-open glare resolution.
 */
public final class DataChannelManager implements AutoCloseable {
	private static final Logger log = LoggerFactory.getLogger(DataChannelManager.class);
	private static final SecureRandom RANDOM = new SecureRandom();

	private final Vertx vertx;
	private final Id userId;
	private final CryptoIdentity deviceIdentity;
	private final SignalingChannel signaling;
	private final IceServerProvider iceServerProvider;
	private final boolean ownedIceServerProvider;
	private final DataChannelConfig config;
	private final @Nullable BiFunction<Id, SignalMessage, @Nullable DataChannelListener> incomingHandler;
	private final AtomicLong lastSessionIdMillis = new AtomicLong();

	private final Map<String, DataChannel> channelsBySession = new ConcurrentHashMap<>();
	private final Map<String, AdmittingOffer> admittingOffers = new ConcurrentHashMap<>();
	private final Map<Id, PeerNegotiationState> negotiationsByPeer = new ConcurrentHashMap<>();
	private final Object negotiationLock = new Object();
	private final AutoCloseable signalingSubscription;
	private volatile boolean closed;

	private DataChannelManager(Builder builder, IceServerProvider iceServerProvider, boolean ownedIceServerProvider) {
		this.vertx = builder.vertx;
		this.userId = Objects.requireNonNull(builder.userId, "userId");
		this.deviceIdentity = Objects.requireNonNull(builder.deviceIdentity, "deviceIdentity");
		this.signaling = builder.signaling;
		this.iceServerProvider = iceServerProvider;
		this.ownedIceServerProvider = ownedIceServerProvider;
		this.config = builder.config;
		this.incomingHandler = builder.incomingHandler;

		this.signalingSubscription = this.signaling.onMessage(this::onSignalReceived);
	}

	/**
	 * Starts building a {@link DataChannelManager}.
	 *
	 * @param vertx       Vert.x instance
	 * @param signaling   signaling transport for exchanging offers, answers, and candidates
	 * @return a new builder
	 */
	public static Builder builder(Vertx vertx, SignalingChannel signaling) {
		return new Builder(vertx, signaling);
	}

	/** @return Boson user ID */
	public Id getUserId() {
		return userId;
	}

	/** @return local Boson peer ID */
	public Id getLocalPeerId() {
		return deviceIdentity.getId();
	}

	/** @return default channel configuration */
	public DataChannelConfig getConfig() {
		return config;
	}

	/**
	 * Opens a new {@link DataChannel} to {@code remotePeerId} and returns a future that completes
	 * once the channel reaches {@link ChannelState#CONNECTED}.
	 *
	 * <p>If both peers initiate an offer simultaneously (glare), deterministic comparison of
	 * {@code (tieBreaker, peerId)} keeps one peer as offerer and transparently transitions the
	 * other to answerer using the same {@code listener}, so both callers' futures complete with a
	 * connected channel.
	 *
	 * @param remotePeerId target Boson peer ID
	 * @param listener     lifecycle, stream, and datagram listener for the channel
	 * @return a future completing with the connected {@link DataChannel}
	 */
	public CompletableFuture<DataChannel> openChannel(Id remotePeerId, DataChannelListener listener) {
		Objects.requireNonNull(remotePeerId, "remotePeerId");
		Objects.requireNonNull(listener, "listener");
		if (closed) {
			return ContextualFuture.failedFuture(
					new ChannelException(ChannelException.ErrorCode.CLOSED, "DataChannelManager is closed"));
		}

		Promise<DataChannel> promise = promise();
		PendingOutbound pending = new PendingOutbound(remotePeerId, listener, promise);

		boolean startNow;
		synchronized (negotiationLock) {
			if (closed) {
				return ContextualFuture.failedFuture(
						new ChannelException(ChannelException.ErrorCode.CLOSED, "DataChannelManager is closed"));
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
		return ContextualFuture.of(promise);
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

	String newSessionId() {
		String localId = getLocalPeerId().toBase58String();
		long ts = lastSessionIdMillis.updateAndGet(prev -> Math.max(System.currentTimeMillis(), prev + 1L));
		return localId.substring(0, 3) + localId.substring(localId.length() - 3) + '-' + ts;
	}

	private boolean startSingleOutbound(PendingOutbound pending) {
		if (closed) {
			if (pending.claimed.compareAndSet(false, true)) {
				pending.result.tryFail(new ChannelException(ChannelException.ErrorCode.CLOSED, "DataChannelManager is closed"));
			}
			return false;
		}

		String sessionId = newSessionId();
		DataChannel channel = null;
		try {
			// Use a non-zero 63-bit unsigned value so CBOR always encodes Major Type 0 (u64-compatible).
			long tieBreaker = RANDOM.nextLong() & Long.MAX_VALUE;
			if (tieBreaker == 0L) {
				tieBreaker = 1L;
			}

			DataChannel created = new DataChannel(
					vertx, deviceIdentity, pending.remotePeerId, sessionId,
					true, tieBreaker, config,
					signaling, iceServerProvider, pending.listener,
					ch -> channelsBySession.remove(sessionId, ch));
			channel = created;

			synchronized (negotiationLock) {
				if (closed) {
					created.disposeUnusedSilently();
					if (pending.claimed.compareAndSet(false, true)) {
						pending.result.tryFail(new ChannelException(ChannelException.ErrorCode.CLOSED, "DataChannelManager is closed"));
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

			channelsBySession.put(sessionId, created);
			if (closed) {
				channelsBySession.remove(sessionId, created);
				created.disposeUnusedSilently();
				if (pending.claimed.compareAndSet(false, true)) {
					pending.result.tryFail(new ChannelException(ChannelException.ErrorCode.CLOSED, "DataChannelManager is closed"));
				}
				return false;
			}

			created.readyFuture().onComplete(ar -> {
				if (!pending.claimed.compareAndSet(false, true)) {
					// Glare handler has already claimed result and chained the replacement answerer channel.
					return;
				}
				try {
					if (ar.failed()) {
						pending.result.tryFail(ar.cause());
					} else {
						pending.result.tryComplete(ar.result());
					}
				} finally {
					finishPendingOutbound(pending);
				}
			});

			created.startOfferer();
			return true;
		} catch (ChannelException | RuntimeException | Error t) {
			if (channel != null) {
				channelsBySession.remove(sessionId, channel);
				channel.disposeUnusedSilently();
			}
			if (pending.claimed.compareAndSet(false, true)) {
				pending.result.tryFail(t);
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
	public List<DataChannel> getActiveChannels() {
		return new ArrayList<>(channelsBySession.values());
	}

	private void onSignalReceived(Id fromPeerId, SignalMessage msg) {
		if (closed) {
			return;
		}
		String sessionId = msg.getSessionId();
		if (msg.getType() == SignalType.OFFER) {
			handleIncomingOffer(fromPeerId, sessionId, msg);
			return;
		}

		DataChannel existing = channelsBySession.get(sessionId);
		if (existing == null) {
			if (bufferForAdmittingSession(fromPeerId, sessionId, msg)) {
				return;
			}
			if (updateQueuedInboundOffer(fromPeerId, sessionId, msg)) {
				return;
			}
			// Re-check in case the session moved from inboundQueue -> admittingOffers -> channelsBySession.
			if (bufferForAdmittingSession(fromPeerId, sessionId, msg)) {
				return;
			}
			existing = channelsBySession.get(sessionId);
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

	private void handleIncomingOffer(Id fromPeerId, String sessionId, SignalMessage offer) {
		DataChannel existingSameSession = channelsBySession.get(sessionId);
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

		DataChannel forwardTo = null;
		AdmittingOffer mine = null;
		GlareResolution glare = null;
		synchronized (negotiationLock) {
			if (closed) {
				return;
			}
			DataChannel existing = channelsBySession.get(sessionId);
			if (existing != null) {
				if (existing.getRemotePeerId().equals(fromPeerId)) {
					forwardTo = existing;
				}
			} else {
				AdmittingOffer existingAdmitting = admittingOffers.get(sessionId);
				if (existingAdmitting != null) {
					if (bufferIntoAdmitting(existingAdmitting, fromPeerId, offer)) {
						return;
					}
					admittingOffers.remove(sessionId, existingAdmitting);
					existing = channelsBySession.get(sessionId);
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
							if (queued.sessionId.equals(sessionId)) {
								queued.mergeCandidates(offer);
								return;
							}
						}
					}
					PeerNegotiationState state = existingState != null
							? existingState
							: negotiationsByPeer.computeIfAbsent(fromPeerId, k -> new PeerNegotiationState());
					glare = resolveGlareOrReserveInboundLocked(state, fromPeerId, sessionId, offer);
					if (!glare.localWon && !glare.deferred) {
						// Only claim admittingOffers when actually admitting now; deferred offers go
						// straight into inboundQueue under negotiationLock with zero handoff gap.
						mine = new AdmittingOffer(fromPeerId);
						admittingOffers.put(sessionId, mine);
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
				DataChannel localOfferChannel = outbound.channel;
				log.debug("Glare with {}: remote offer wins; switching to answerer", fromPeerId);
				if (localOfferChannel != null) {
					localOfferChannel.yieldSilentlyForGlare();
				}
				DataChannel answerer;
				try {
					answerer = acceptOfferWithListener(fromPeerId, sessionId, offer, outbound.listener);
				} catch (ChannelException | RuntimeException e) {
					try {
						outbound.result.tryFail(e);
					} finally {
						finishPendingOutbound(outbound);
					}
					return;
				}
				if (answerer == null) {
					try {
						outbound.result.tryFail(new ChannelException(ChannelException.ErrorCode.CLOSED, "DataChannelManager is closed"));
					} finally {
						finishPendingOutbound(outbound);
					}
					return;
				}
				answerer.readyFuture().onComplete(ar -> {
					try {
						if (ar.failed()) {
							outbound.result.tryFail(ar.cause());
						} else {
							outbound.result.tryComplete(ar.result());
						}
					} finally {
						finishPendingOutbound(outbound);
					}
				});
				return;
			}

			inboundReserved = true;
			inboundHandedOff = admitReservedInboundOffer(fromPeerId, sessionId, offer, mine);
		} finally {
			finishAdmittingOffer(fromPeerId, sessionId, mine);
			if (inboundReserved && !inboundHandedOff) {
				finishInboundNegotiation(fromPeerId);
			}
		}
	}

	private boolean bufferForAdmittingSession(Id fromPeerId, String sessionId, SignalMessage msg) {
		AdmittingOffer admitting = admittingOffers.get(sessionId);
		if (admitting == null) {
			return false;
		}
		return bufferIntoAdmitting(admitting, fromPeerId, msg);
	}

	private static boolean bufferIntoAdmitting(AdmittingOffer admitting, Id fromPeerId, SignalMessage msg) {
		return admitting.update(a -> {
			if (!a.peerId.equals(fromPeerId)) {
				return true;
			}
			if (a.done) {
				return false;
			}
			if (msg.getType() == SignalType.CLOSE) {
				a.closed = true;
			}
			a.deferred.add(msg);
			return true;
		});
	}

	private void finishAdmittingOffer(Id fromPeerId, String sessionId, AdmittingOffer admitting) {
		List<SignalMessage> extra = admitting.update(a -> {
			if (admitting.done) {
				return List.of();
			}
			a.done = true;
			admittingOffers.remove(sessionId, a);
			return a.deferred.isEmpty() ? List.of() : List.copyOf(a.deferred);
		});
		if (extra.isEmpty()) {
			return;
		}
		DataChannel admitted = channelsBySession.get(sessionId);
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

	private static void forwardOfferCandidates(DataChannel channel, SignalMessage offer) {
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

	private @Nullable DataChannel acceptOfferWithListener(Id fromPeerId, String sessionId,
														  SignalMessage offer, DataChannelListener listener) throws ChannelException {
		DataChannel answerer = new DataChannel(
				vertx, deviceIdentity, fromPeerId, offer.getSessionId(),
				false, 0L, config,
				signaling, iceServerProvider, listener,
				ch -> channelsBySession.remove(sessionId, ch));
		DataChannel existing = channelsBySession.putIfAbsent(sessionId, answerer);
		if (existing != null) {
			answerer.disposeUnusedSilently();
			if (existing.getRemotePeerId().equals(fromPeerId)) {
				forwardOfferCandidates(existing, offer);
			}
			return null;
		}
		if (closed) {
			channelsBySession.remove(sessionId, answerer);
			answerer.disposeUnusedSilently();
			return null;
		}
		answerer.startAnswerer(offer);
		return answerer;
	}

	private void sendRejectionClose(Id fromPeerId, String sessionId) {
		try {
			signaling.send(fromPeerId, SignalMessage.builder(SignalType.CLOSE, sessionId)
					.reasonCode(1)
					.build())
					.exceptionally(err -> null);
		} catch (RuntimeException e) {
			log.debug("Failed to send rejection CLOSE to {}: {}", fromPeerId, e.getMessage());
		}
	}

	private boolean admitReservedInboundOffer(Id fromPeerId, String sessionId,
			SignalMessage offer, AdmittingOffer admitting) {
		if (closed || isStaleOffer(offer)) {
			return false;
		}
		if (channelsBySession.containsKey(sessionId)) {
			return false;
		}
		if (incomingHandler == null) {
			log.debug("Rejecting incoming OFFER from {}: no incoming channel handler configured", fromPeerId);
			sendRejectionClose(fromPeerId, offer.getSessionId());
			return false;
		}

		DataChannelListener listener;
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

		boolean canceledDuringHandler = admitting.update(a -> a.closed);
		if (canceledDuringHandler) {
			log.debug("Inbound OFFER from {} was canceled by CLOSE during admission", fromPeerId);
			return false;
		}

		DataChannel answerer;
		try {
			answerer = acceptOfferWithListener(fromPeerId, sessionId, offer, listener);
		} catch (ChannelException | RuntimeException e) {
			log.warn("Failed to start answerer channel for peer {}", fromPeerId, e);
			return false;
		}
		if (answerer != null) {
			answerer.readyFuture().onComplete(ar -> finishInboundNegotiation(fromPeerId));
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
			AdmittingOffer existing = admittingOffers.putIfAbsent(queued.sessionId, admitting);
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
				admittingOffers.remove(queued.sessionId, existing);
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
						current.queued.fromPeerId, current.queued.sessionId, current.queued.offer, current.admitting);
			} catch (RuntimeException e) {
				log.warn("Unexpected error admitting queued offer from {}", current.queued.fromPeerId, e);
			} finally {
				finishAdmittingOffer(current.queued.fromPeerId, current.queued.sessionId, current.admitting);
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

	private boolean updateQueuedInboundOffer(Id fromPeerId, String sessionId, SignalMessage msg) {
		synchronized (negotiationLock) {
			PeerNegotiationState state = negotiationsByPeer.get(fromPeerId);
			if (state == null || state.inboundQueue.isEmpty()) {
				return false;
			}
			for (QueuedInboundOffer queued : state.inboundQueue) {
				if (queued.sessionId.equals(sessionId)) {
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
			Id remotePeerId, String sessionId, SignalMessage offer) {
		if (state.outboundActive) {
			PendingOutbound head = state.outboundQueue.peekFirst();
			if (head != null && head.channel != null && !head.claimed.get()) {
				DataChannel localOfferChannel = Objects.requireNonNull(head.channel);
				if (localWinsGlare(localOfferChannel.getTieBreaker(), getLocalPeerId(),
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
				enqueueOrUpdateInboundOfferLocked(state, remotePeerId, sessionId, offer);
				return GlareResolution.DEFERRED;
			}
		}
		if (state.inboundActive) {
			enqueueOrUpdateInboundOfferLocked(state, remotePeerId, sessionId, offer);
			return GlareResolution.DEFERRED;
		}
		state.inboundActive = true;
		return GlareResolution.NONE;
	}

	private static void enqueueOrUpdateInboundOfferLocked(PeerNegotiationState state,
			Id fromPeerId, String sessionId, SignalMessage offer) {
		for (QueuedInboundOffer existing : state.inboundQueue) {
			if (existing.sessionId.equals(sessionId)) {
				existing.mergeCandidates(offer);
				return;
			}
		}
		state.inboundQueue.addLast(new QueuedInboundOffer(fromPeerId, sessionId, offer));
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
			pending.result.tryFail(new ChannelException(ChannelException.ErrorCode.CLOSED, "DataChannelManager is closed"));
		}
		List<Future<Void>> futures = new ArrayList<>();
		for (DataChannel ch : new ArrayList<>(channelsBySession.values())) {
			futures.add(ch.closeInternal(0L, "manager closed"));
		}
		if (ownedIceServerProvider && iceServerProvider instanceof AutoCloseable provider) {
			try {
				provider.close();
			} catch (Exception e) {
				log.debug("Error closing owned ICE server provider: {}", e.getMessage());
			}
		}
		Future<Void> future = Future.join(futures).mapEmpty();
		return ContextualFuture.of(future);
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
		final String sessionId;
		SignalMessage offer;

		QueuedInboundOffer(Id fromPeerId, String sessionId, SignalMessage offer) {
			this.fromPeerId = fromPeerId;
			this.sessionId = sessionId;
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

	private static <T extends @Nullable Object> Promise<T> promise() {
		Context ctx = Vertx.currentContext();
		return ctx instanceof ContextInternal ci ? ci.promise() : Promise.promise();
	}

	private static final class PendingOutbound {
		final Id remotePeerId;
		final DataChannelListener listener;
		final Promise<DataChannel> result;
		volatile @Nullable DataChannel channel;
		final AtomicBoolean claimed = new AtomicBoolean();

		PendingOutbound(Id remotePeerId, DataChannelListener listener, Promise<DataChannel> result) {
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

		<R> R update(Function<AdmittingOffer, R> updater) {
			synchronized (this) {
				return updater.apply(this);
			}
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

	/** Builder for {@link DataChannelManager}. */
	public static final class Builder {
		private final Vertx vertx;
		private final SignalingChannel signaling;
		private @Nullable Id userId;
		private @Nullable CryptoIdentity deviceIdentity;
		private @Nullable IceServerProvider iceServerProvider;
		private @Nullable Id iceServicePeerId;
		private @Nullable String iceServiceUrl;
		private DataChannelConfig config = DataChannelConfig.defaults();
		private @Nullable BiFunction<Id, SignalMessage, @Nullable DataChannelListener> incomingHandler;

		private Builder(Vertx vertx, SignalingChannel signaling) {
			this.vertx = Objects.requireNonNull(vertx, "vertx");
			this.signaling = Objects.requireNonNull(signaling, "signaling");
		}

		/**
		 * Sets the Boson user ID owning this device.
		 *
		 * @param userId Boson user ID
		 * @return this builder
		 */
		public Builder userId(Id userId) {
			this.userId = Objects.requireNonNull(userId, "userId");
			return this;
		}

		/**
		 * Supplies the local device Ed25519 private key used as the local peer identity, to embed a
		 * Boson identity binding inside each channel's ephemeral TLS certificate, and to sign
		 * self-issued TURN access tokens when {@link #iceServer(Id, String)} is configured.
		 *
		 * @param deviceKey local device Ed25519 private key
		 * @return this builder
		 */
		public Builder deviceKey(Signature.PrivateKey deviceKey) {
			Objects.requireNonNull(deviceKey, "deviceKey");
			this.deviceIdentity = new CryptoIdentity(Signature.KeyPair.fromPrivateKey(deviceKey));
			return this;
		}

		/**
		 * Supplies the local device identity used as the local peer identity, to embed a Boson
		 * identity binding inside each channel's ephemeral TLS certificate, and to sign self-issued
		 * TURN access tokens when {@link #iceServer(Id, String)} is configured.
		 *
		 * @param deviceIdentity local device identity
		 * @return this builder
		 */
		public Builder deviceIdentity(CryptoIdentity deviceIdentity) {
			this.deviceIdentity = Objects.requireNonNull(deviceIdentity, "deviceIdentity");
			return this;
		}

		/**
		 * Sets the STUN/TURN server provider (defaults to {@link IceServerProvider#none()} unless
		 * {@link #iceServer(Id, String)} is configured).
		 *
		 * @param provider ICE server provider
		 * @return this builder
		 */
		public Builder iceServerProvider(IceServerProvider provider) {
			this.iceServerProvider = Objects.requireNonNull(provider, "provider");
			return this;
		}

		/**
		 * Configures a manager-owned {@link BosonIceServerProvider} targeting the specified Boson
		 * TURN service endpoint. Ignored if an explicit {@link #iceServerProvider(IceServerProvider)}
		 * is also supplied. The created provider is closed automatically when the manager closes.
		 *
		 * @param iceServerPeerId TURN service peer ID (used for token audience and TLS pinning)
		 * @param iceServerUrl    TURN service base HTTP/HTTPS URL
		 * @return this builder
		 */
		public Builder iceServer(Id iceServerPeerId, String iceServerUrl) {
			this.iceServicePeerId = Objects.requireNonNull(iceServerPeerId, "iceServerPeerId");
			this.iceServiceUrl = Objects.requireNonNull(iceServerUrl, "iceServerUrl");
			return this;
		}

		/**
		 * Sets channel configuration (defaults to {@link DataChannelConfig#defaults()}).
		 *
		 * @param config channel configuration
		 * @return this builder
		 */
		public Builder config(DataChannelConfig config) {
			this.config = Objects.requireNonNull(config, "config");
			return this;
		}

		/**
		 * Registers the handler invoked for incoming channel offers. Returning a non-null
		 * {@link DataChannelListener} accepts the channel; returning {@code null} rejects it.
		 *
		 * @param handler incoming offer handler
		 * @return this builder
		 */
		public Builder incomingHandler(
				@Nullable BiFunction<Id, SignalMessage, @Nullable DataChannelListener> handler) {
			this.incomingHandler = handler;
			return this;
		}

		/**
		 * Builds the {@link DataChannelManager} and registers its message listener on the
		 * {@link SignalingChannel}.
		 *
		 * @return a new manager instance
		 */
		public DataChannelManager build() {
			if (userId == null)
				throw new IllegalStateException("userId must be set");
			if (deviceIdentity == null)
				throw new IllegalStateException("deviceIdentity must be set");

			IceServerProvider provider = iceServerProvider;
			boolean ownedProvider = false;
			if (provider == null) {
				if (iceServicePeerId != null && iceServiceUrl != null) {
					provider = BosonIceServerProvider.builder(vertx)
							.userId(userId)
							.deviceIdentity(deviceIdentity)
							.turnServicePeerId(iceServicePeerId)
							.turnServiceUrl(iceServiceUrl)
							.build();
					ownedProvider = true;
				} else {
					provider = IceServerProvider.none();
				}
			}
			return new DataChannelManager(this, provider, ownedProvider);
		}
	}
}
