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

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.nio.ByteBuffer;
import java.util.Objects;

import io.bosonnetwork.crypto.Hash;
import io.bosonnetwork.ice.Candidate;
import io.bosonnetwork.ice.CandidateType;
import io.bosonnetwork.ice.TransportType;
import io.bosonnetwork.utils.Hex;

/**
 * Compact wire representation of an ICE candidate carried inside a CBOR {@link SignalMessage}.
 *
 * <p>Binary packing format (13 bytes for IPv4, 25 bytes for IPv6):
 * <pre>
 *   byte 0:      flags = (typeCode &lt;&lt; 2) | transportCode
 *   byte 1:      componentId (1..255)
 *   bytes 2..5:  priority (unsigned 32-bit big-endian)
 *   byte 6:      ipLen (4 or 16)
 *   bytes 7..:   raw IP bytes (4 or 16)
 *   last 2B:     port (unsigned 16-bit big-endian)
 * </pre>
 */
public final class SignalCandidate {
	private final int componentId;
	private final CandidateType type;
	private final TransportType transport;
	private final long priority;
	private final InetSocketAddress address;

	/**
	 * Creates a compact signaling candidate.
	 *
	 * @param componentId 1-based ICE component id ({@code 1..255})
	 * @param type        candidate type
	 * @param transport   transport protocol
	 * @param priority    unsigned 32-bit ICE priority ({@code 0..0xFFFFFFFFL})
	 * @param address     resolved candidate socket address
	 */
	public SignalCandidate(int componentId, CandidateType type, TransportType transport,
			long priority, InetSocketAddress address) {
		if (componentId < 1 || componentId > 255) {
			throw new IllegalArgumentException("componentId must be in 1..255");
		}
		Objects.requireNonNull(type, "type");
		Objects.requireNonNull(transport, "transport");
		if (priority < 0 || priority > 0xFFFFFFFFL) {
			throw new IllegalArgumentException("priority must be in 0..0xFFFFFFFFL");
		}
		if (address == null || address.isUnresolved() || address.getAddress() == null) {
			throw new IllegalArgumentException("address must be non-null and resolved");
		}
		if (address.getPort() <= 0 || address.getPort() > 65535) {
			throw new IllegalArgumentException("port must be in 1..65535");
		}
		this.componentId = componentId;
		this.type = type;
		this.transport = transport;
		this.priority = priority;
		this.address = address;
	}

	/**
	 * Converts a {@link Candidate} gathered by {@code BosonIce} into a {@link SignalCandidate}.
	 *
	 * @param candidate gathered ICE candidate
	 * @return compact wire candidate
	 */
	public static SignalCandidate fromIceCandidate(Candidate candidate) {
		Objects.requireNonNull(candidate, "candidate");
		return new SignalCandidate(
				candidate.componentId(),
				candidate.type(),
				candidate.transport(),
				candidate.priority(),
				candidate.address());
	}

	/**
	 * Converts this wire candidate back into a {@link Candidate} for {@code IceAgent.addRemoteCandidate}.
	 *
	 * @return ICE candidate with a deterministic RFC 8445 foundation
	 */
	public Candidate toIceCandidate() {
		byte[] packed = pack();
		byte[] digest = Hash.sha256(packed);
		String foundation = "c" + Hex.encode(digest, 0, 6);
		return Candidate.builder(componentId, type, transport, foundation, address)
				.priority(priority)
				.build();
	}

	/**
	 * Packs this candidate into compact binary form (13 bytes IPv4, 25 bytes IPv6).
	 *
	 * @return compact binary representation
	 */
	public byte[] pack() {
		byte[] ip = address.getAddress().getAddress();
		int typeCode = typeToCode(type);
		int transportCode = transport == TransportType.TCP ? 1 : 0;
		ByteBuffer bb = ByteBuffer.allocate(9 + ip.length);
		bb.put((byte) ((typeCode << 2) | transportCode));
		bb.put((byte) componentId);
		bb.putInt((int) priority);
		bb.put((byte) ip.length);
		bb.put(ip);
		bb.putShort((short) address.getPort());
		return bb.array();
	}

	/**
	 * Unpacks a compact binary candidate produced by {@link #pack()}.
	 *
	 * @param raw packed bytes
	 * @return decoded {@link SignalCandidate}
	 * @throws IllegalArgumentException if malformed
	 */
	public static SignalCandidate unpack(byte[] raw) {
		Objects.requireNonNull(raw, "raw");
		if (raw.length != 13 && raw.length != 25) {
			throw new IllegalArgumentException("Invalid packed candidate length: " + raw.length);
		}
		ByteBuffer bb = ByteBuffer.wrap(raw);
		int flags = bb.get() & 0xFF;
		int typeCode = (flags >>> 2) & 0x03;
		int transportCode = flags & 0x03;
		if ((flags & 0xF0) != 0 || transportCode > 1) {
			throw new IllegalArgumentException("Invalid candidate flags: " + flags);
		}
		int componentId = bb.get() & 0xFF;
		long priority = Integer.toUnsignedLong(bb.getInt());
		int ipLen = bb.get() & 0xFF;
		if ((ipLen != 4 && ipLen != 16) || raw.length != 9 + ipLen) {
			throw new IllegalArgumentException("Invalid candidate IP length: " + ipLen);
		}
		byte[] ipBytes = new byte[ipLen];
		bb.get(ipBytes);
		int port = bb.getShort() & 0xFFFF;
		InetAddress inet;
		try {
			inet = InetAddress.getByAddress(ipBytes);
		} catch (UnknownHostException e) {
			throw new IllegalArgumentException("Invalid IP bytes", e);
		}
		return new SignalCandidate(
				componentId,
				codeToType(typeCode),
				transportCode == 1 ? TransportType.TCP : TransportType.UDP,
				priority,
				new InetSocketAddress(inet, port));
	}

	private static int typeToCode(CandidateType type) {
		return switch (type) {
			case HOST -> 0;
			case SERVER_REFLEXIVE -> 1;
			case PEER_REFLEXIVE -> 2;
			case RELAYED -> 3;
		};
	}

	private static CandidateType codeToType(int code) {
		return switch (code) {
			case 0 -> CandidateType.HOST;
			case 1 -> CandidateType.SERVER_REFLEXIVE;
			case 2 -> CandidateType.PEER_REFLEXIVE;
			case 3 -> CandidateType.RELAYED;
			default -> throw new IllegalArgumentException("Unknown candidate type code: " + code);
		};
	}

	/** @return 1-based component identifier */
	public int getComponentId() {
		return componentId;
	}

	/** @return candidate type */
	public CandidateType getType() {
		return type;
	}

	/** @return transport protocol */
	public TransportType getTransport() {
		return transport;
	}

	/** @return unsigned 32-bit candidate priority */
	public long getPriority() {
		return priority;
	}

	/** @return resolved candidate socket address */
	public InetSocketAddress getAddress() {
		return address;
	}

	@Override
	public boolean equals(Object other) {
		if (this == other)
			return true;

		if (other instanceof SignalCandidate that)
			return componentId == that.componentId
					&& type == that.type
					&& transport == that.transport
					&& priority == that.priority
					&& address.equals(that.address);

		return false;
	}

	@Override
	public int hashCode() {
		return Objects.hash(componentId, type, transport, priority, address);
	}

	@Override
	public String toString() {
		return "SignalCandidate[comp=" + componentId + ", " + type + ", " + transport
				+ ", prio=" + priority + ", addr=" + address + "]";
	}
}
