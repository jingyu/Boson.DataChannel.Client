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
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

import io.bosonnetwork.Value;
import io.bosonnetwork.crypto.CryptoBox;
import io.bosonnetwork.crypto.CryptoIdentity;
import io.bosonnetwork.ice.Candidate;
import io.bosonnetwork.ice.CandidateType;
import io.bosonnetwork.ice.TransportType;
import io.bosonnetwork.utils.StringUtils;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SignalCodecTest {
	private static byte[] fillBytes(int len, int seed) {
		byte[] out = new byte[len];
		for (int i = 0; i < len; i++) {
			out[i] = (byte) ((seed + i * 31) & 0xFF);
		}
		return out;
	}

	@Test
	void offerRoundTripAndCompactSize() throws Exception {
		String sessionId = StringUtils.random(16);
		byte[] fp = fillBytes(32, 7);

		List<SignalCandidate> cands = List.of(
				new SignalCandidate(1, CandidateType.HOST, TransportType.UDP, 2130706431L,
						new InetSocketAddress(InetAddress.getByName("192.168.1.42"), 51234)),
				new SignalCandidate(1, CandidateType.SERVER_REFLEXIVE, TransportType.UDP, 1694498815L,
						new InetSocketAddress(InetAddress.getByName("203.0.113.99"), 60001)),
				new SignalCandidate(1, CandidateType.RELAYED, TransportType.UDP, 16777215L,
						new InetSocketAddress(InetAddress.getByName("198.51.100.10"), 49152)),
				new SignalCandidate(1, CandidateType.HOST, TransportType.UDP, 2130706175L,
						new InetSocketAddress(InetAddress.getByName("2001:db8::42"), 51235)));

		assertEquals(13, cands.get(0).pack().length);
		assertEquals(25, cands.get(3).pack().length);

		SignalMessage offer = SignalMessage.builder(SignalType.OFFER, sessionId)
				.iceCredentials("ufrag1234", "password1234567890123456")
				.certFingerprint(fp)
				.candidates(cands)
				.endOfCandidates(true)
				.alpn("boson-dc/1")
				.tieBreaker(0x0102030405060708L)
				.build();

		byte[] encoded = SignalCodec.encode(offer);
		int dhtLimit = Value.MAX_ENCRYPTED_DATA_BYTES - CryptoBox.MAC_BYTES;
		assertTrue(encoded.length < 300,
				"Compact CBOR OFFER with 4 candidates should be well under 300B, got " + encoded.length);
		assertTrue(encoded.length <= dhtLimit, "OFFER must fit within DHT ceiling");

		SignalMessage decoded = SignalCodec.decode(encoded);
		assertEquals(offer, decoded);
	}

	@Test
	void answerCandidatesAndCloseRoundTrip() throws Exception {
		String sessionId = StringUtils.random(16);
		byte[] fp = fillBytes(32, 22);

		SignalMessage answer = SignalMessage.builder(SignalType.ANSWER, sessionId)
				.iceCredentials("ansUfrag", "ansPassword01234567890123")
				.certFingerprint(fp)
				.alpn("boson-dc/1")
				.build();
		assertEquals(answer, SignalCodec.decode(SignalCodec.encode(answer)));

		SignalMessage trickle = SignalMessage.builder(SignalType.CANDIDATES, sessionId)
				.addCandidate(new SignalCandidate(1, CandidateType.PEER_REFLEXIVE, TransportType.TCP, 1853824767L,
						new InetSocketAddress(InetAddress.getByName("10.0.0.5"), 443)))
				.endOfCandidates(false)
				.build();
		assertEquals(trickle, SignalCodec.decode(SignalCodec.encode(trickle)));

		SignalMessage close = SignalMessage.builder(SignalType.CLOSE, sessionId)
				.reasonCode(42)
				.build();
		assertEquals(close, SignalCodec.decode(SignalCodec.encode(close)));
	}

	@Test
	void candidateBridgeToAndFromBosonIce() throws Exception {
		InetSocketAddress ipv4 = new InetSocketAddress(InetAddress.getByName("198.51.100.7"), 41234);
		SignalCandidate sc = new SignalCandidate(1, CandidateType.SERVER_REFLEXIVE, TransportType.UDP, 1694498815L, ipv4);
		Candidate ice = sc.toIceCandidate();
		assertEquals(CandidateType.SERVER_REFLEXIVE, ice.type());
		assertEquals(TransportType.UDP, ice.transport());
		assertEquals(1694498815L, ice.priority());
		assertEquals(ipv4, ice.address());

		SignalCandidate roundTripped = SignalCandidate.fromIceCandidate(ice);
		assertEquals(sc, roundTripped);
	}

	@Test
	void malformedCborRejectedWithSignalingError() {
		ChannelException ex = assertThrows(ChannelException.class,
				() -> SignalCodec.decode(new byte[]{(byte) 0xFF, 0x01, 0x02}));
		assertEquals(ChannelException.ErrorCode.SIGNALING_ERROR, ex.getCode());
	}

	@Test
	void dhtSlotKeyDerivationIsSymmetricAndDirectional() throws Exception {
		var alice = new CryptoIdentity();
		var bob = new CryptoIdentity();

		var aliceToBobFromAlice = DhtSignalingChannel.deriveSlotKeyPair(
				alice, bob.getId(), alice.getId(), bob.getId());
		var aliceToBobFromBob = DhtSignalingChannel.deriveSlotKeyPair(
				bob, alice.getId(), alice.getId(), bob.getId());
		assertArrayEquals(aliceToBobFromAlice.publicKey().bytes(), aliceToBobFromBob.publicKey().bytes());
		assertArrayEquals(aliceToBobFromAlice.privateKey().bytes(), aliceToBobFromBob.privateKey().bytes());

		var bobToAliceFromBob = DhtSignalingChannel.deriveSlotKeyPair(
				bob, alice.getId(), bob.getId(), alice.getId());
		var bobToAliceFromAlice = DhtSignalingChannel.deriveSlotKeyPair(
				alice, bob.getId(), bob.getId(), alice.getId());
		assertArrayEquals(bobToAliceFromBob.publicKey().bytes(), bobToAliceFromAlice.publicKey().bytes());
		assertFalse(java.util.Arrays.equals(
				aliceToBobFromAlice.publicKey().bytes(), bobToAliceFromBob.publicKey().bytes()),
				"Directional slots A->B and B->A must be distinct");
	}

	@Test
	void dhtPayloadBudgetTrimsExcessCandidatesWithoutDroppingHeaders() throws Exception {
		String sessionId = StringUtils.random(16);
		byte[] fp = fillBytes(32, 9);
		List<SignalCandidate> many = new ArrayList<>();
		for (int i = 0; i < 60; i++) {
			many.add(new SignalCandidate(1, CandidateType.HOST, TransportType.UDP, 2000000000L - i,
					new InetSocketAddress(InetAddress.getByName("2001:db8::" + (i + 1)), 10000 + i)));
		}

		SignalMessage hugeOffer = SignalMessage.builder(SignalType.OFFER, sessionId)
				.iceCredentials("ufrag1234", "password1234567890123456")
				.certFingerprint(fp)
				.candidates(many)
				.endOfCandidates(true)
				.build();

		int maxPlaintext = Value.MAX_ENCRYPTED_DATA_BYTES - CryptoBox.MAC_BYTES;
		assertTrue(SignalCodec.encode(hugeOffer).length > maxPlaintext);

		byte[] trimmed = DhtSignalingChannel.encodeFittingBudget(hugeOffer);
		assertTrue(trimmed.length <= maxPlaintext, "Trimmed payload must fit within " + maxPlaintext + "B");

		SignalMessage decoded = SignalCodec.decode(trimmed);
		assertEquals(SignalType.OFFER, decoded.getType());
		assertArrayEquals(fp, decoded.getCertFingerprint());
		assertEquals("ufrag1234", decoded.getIceUfrag());
		assertTrue(decoded.getCandidates().size() >= 15 && decoded.getCandidates().size() < many.size());
		assertNotEquals(0, decoded.getCandidates().size());
	}

	@Test
	void tieBreakerRejectsNegativeOutboundAndDecodesFullUnsigned64BitFromRust() throws Exception {
		String sessionId = StringUtils.random(16);
		byte[] fp = fillBytes(32, 32);
		SignalMessage negativeTie = SignalMessage.builder(SignalType.OFFER, sessionId)
				.iceCredentials("ufrag1234", "password1234567890123456")
				.certFingerprint(fp)
				.tieBreaker(-1L)
				.build();
		ChannelException encErr = assertThrows(ChannelException.class, () -> SignalCodec.encode(negativeTie));
		assertEquals(ChannelException.ErrorCode.SIGNALING_ERROR, encErr.getCode());

		// Construct raw CBOR map for OFFER with 9: 0xFFFFFFFFFFFFFFFF (Major Type 0 uint64).
		byte[] ufrag = "ufrag1234".getBytes(java.nio.charset.StandardCharsets.UTF_8);
		byte[] pwd = "password1234567890123456".getBytes(java.nio.charset.StandardCharsets.UTF_8);
		java.io.ByteArrayOutputStream raw = new java.io.ByteArrayOutputStream();
		raw.write(0xA7); // map(7)
		raw.write(0x00); raw.write(0x01); // 0: 1 (version)
		raw.write(0x01); raw.write(0x01); // 1: 1 (OFFER)
		raw.write(0x02); raw.write(0x60 + sessionId.length()); // 2: text(?)
		raw.writeBytes(sessionId.getBytes(StandardCharsets.UTF_8));
		raw.write(0x03); raw.write(0x60 + ufrag.length); // 3: text(9)
		raw.writeBytes(ufrag);
		raw.write(0x04); raw.write(0x78); raw.write(pwd.length); // 4: text(24)
		raw.writeBytes(pwd);
		raw.write(0x05); raw.write(0x58); raw.write(fp.length); // 5: bytes(32)
		raw.writeBytes(fp);
		raw.write(0x09); raw.write(0x1B); // 9: uint64 (Major Type 0, additional info 27)
		for (int i = 0; i < 8; i++) {
			raw.write(0xFF);
		}
		SignalMessage decoded = SignalCodec.decode(raw.toByteArray());
		assertEquals(-1L, decoded.getTieBreaker(), "0xFFFFFFFFFFFFFFFF must decode into Java unsigned long bits");

		// Reject negative CBOR Major Type 1 tieBreaker (0x20 = -1)
		java.io.ByteArrayOutputStream negRaw = new java.io.ByteArrayOutputStream();
		negRaw.write(0xA7);
		negRaw.write(0x00); negRaw.write(0x01);
		negRaw.write(0x01); negRaw.write(0x01);
		negRaw.write(0x02); negRaw.write(0x60 + sessionId.length());
		negRaw.writeBytes(sessionId.getBytes(StandardCharsets.UTF_8));
		negRaw.write(0x03); negRaw.write(0x60 + ufrag.length);
		negRaw.writeBytes(ufrag);
		negRaw.write(0x04); negRaw.write(0x78); negRaw.write(pwd.length);
		negRaw.writeBytes(pwd);
		negRaw.write(0x05); negRaw.write(0x58); negRaw.write(fp.length);
		negRaw.writeBytes(fp);
		negRaw.write(0x09); negRaw.write(0x20); // 9: -1 (Major Type 1)
		ChannelException decErr = assertThrows(ChannelException.class, () -> SignalCodec.decode(negRaw.toByteArray()));
		assertEquals(ChannelException.ErrorCode.SIGNALING_ERROR, decErr.getCode());
	}

	@Test
	void signalCandidateRejectsPortZeroAndIceServerRejectsUnbracketedIpv6() throws Exception {
		InetAddress ip = InetAddress.getByName("192.0.2.5");
		assertThrows(IllegalArgumentException.class, () -> new SignalCandidate(
				1, CandidateType.HOST, TransportType.UDP, 100L, new InetSocketAddress(ip, 0)));

		byte[] packed = new SignalCandidate(1, CandidateType.HOST, TransportType.UDP, 100L,
				new InetSocketAddress(ip, 5000)).pack();
		packed[packed.length - 2] = 0;
		packed[packed.length - 1] = 0;
		assertThrows(IllegalArgumentException.class, () -> SignalCandidate.unpack(packed));

		assertThrows(IllegalArgumentException.class, () -> IceServer.parseUri("stun:2001:db8::1", null, null));
		assertThrows(IllegalArgumentException.class,
				() -> IceServer.parseUri("turn:2001:db8::1?transport=udp", "u", "p"));
	}

	@Test
	void createdAtRoundTripsAndRejectsNegative() throws Exception {
		String sessionId = StringUtils.random(16);
		byte[] fp = fillBytes(32, 41);
		long ts = 1_760_000_123L;

		SignalMessage withTs = SignalMessage.builder(SignalType.OFFER, sessionId)
				.iceCredentials("ufrag1234", "password1234567890123456")
				.certFingerprint(fp)
				.tieBreaker(123L)
				.createdAt(ts)
				.build();
		SignalMessage decoded = SignalCodec.decode(SignalCodec.encode(withTs));
		assertEquals(ts, decoded.getCreatedAt());
		assertEquals(withTs, decoded);

		SignalMessage withoutTs = SignalMessage.builder(SignalType.OFFER, sessionId)
				.iceCredentials("ufrag1234", "password1234567890123456")
				.certFingerprint(fp)
				.tieBreaker(123L)
				.build();
		assertEquals(0L, SignalCodec.decode(SignalCodec.encode(withoutTs)).getCreatedAt());
		assertTrue(SignalCodec.encode(withoutTs).length < SignalCodec.encode(withTs).length);

		assertThrows(IllegalArgumentException.class, () -> SignalMessage.builder(SignalType.CLOSE, sessionId)
				.createdAt(-1L));
		assertThrows(IllegalArgumentException.class, () -> SignalMessage.builder(SignalType.CLOSE, "short7"));
		assertThrows(IllegalArgumentException.class, () -> SignalMessage.builder(
				SignalType.CLOSE, "a".repeat(SignalMessage.MAX_SESSION_ID_LENGTH + 1)));
	}
}
