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

/**
 * End-to-end encrypted peer-to-peer QUIC-over-ICE data channels for Boson clients.
 *
 * <p>Primary entry points:
 * <ul>
 *   <li>{@link io.bosonnetwork.datachannel.DataChannelManager} -- manages signaling, incoming offers,
 *       glare resolution, and opening channels to remote peers.</li>
 *   <li>{@link io.bosonnetwork.datachannel.DataChannel} -- an active ICE + QUIC peer connection
 *       providing multiplexed streams ({@link io.bosonnetwork.datachannel.DataStream}) and unreliable
 *       QUIC datagrams.</li>
 *   <li>{@link io.bosonnetwork.datachannel.SignalingChannel} and
 *       {@link io.bosonnetwork.datachannel.DhtSignalingChannel} -- pluggable signaling SPI and
 *       DHT-subscription reference adapter using compact CBOR messages.</li>
 *   <li>{@link io.bosonnetwork.datachannel.IceServerProvider} and
 *       {@link io.bosonnetwork.datachannel.BosonIceServerProvider} -- STUN/TURN server discovery via
 *       the super node's TURN REST credential endpoint.</li>
 * </ul>
 */
@NullMarked
package io.bosonnetwork.datachannel;

import org.jspecify.annotations.NullMarked;
