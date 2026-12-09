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
import java.io.IOException;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

import com.fasterxml.jackson.core.JsonToken;
import com.fasterxml.jackson.dataformat.cbor.CBORFactory;
import com.fasterxml.jackson.dataformat.cbor.CBORGenerator;
import com.fasterxml.jackson.dataformat.cbor.CBORParser;

/**
 * Compact integer-keyed CBOR wire codec for {@link SignalMessage}.
 *
 * <p>Schema keys:
 * <ul>
 *   <li>{@code 0}: version ({@code int})</li>
 *   <li>{@code 1}: type ({@code int}, {@link SignalType#wireCode()})</li>
 *   <li>{@code 2}: sessionId ({@code String}, {@value SignalMessage#MIN_SESSION_ID_LENGTH}..{@value SignalMessage#MAX_SESSION_ID_LENGTH} characters)</li>
 *   <li>{@code 3}: iceUfrag ({@code String}, optional)</li>
 *   <li>{@code 4}: icePassword ({@code String}, optional)</li>
 *   <li>{@code 5}: certFingerprint ({@code byte[32]}, optional)</li>
 *   <li>{@code 6}: candidates (array of packed {@link SignalCandidate} byte arrays, optional)</li>
 *   <li>{@code 7}: endOfCandidates ({@code boolean}, omitted when {@code false})</li>
 *   <li>{@code 8}: alpn ({@code String}, omitted when default or {@code null})</li>
 *   <li>{@code 9}: tieBreaker ({@code long}, omitted when {@code 0})</li>
 *   <li>{@code 10}: reasonCode ({@code int}, omitted when {@code 0})</li>
 *   <li>{@code 11}: createdAt ({@code long}, Unix epoch seconds, omitted when {@code 0})</li>
 * </ul>
 */
public final class SignalCodec {
	private static final int KEY_VERSION = 0;
	private static final int KEY_TYPE = 1;
	private static final int KEY_SESSION_ID = 2;
	private static final int KEY_ICE_UFRAG = 3;
	private static final int KEY_ICE_PASSWORD = 4;
	private static final int KEY_CERT_FINGERPRINT = 5;
	private static final int KEY_CANDIDATES = 6;
	private static final int KEY_END_OF_CANDIDATES = 7;
	private static final int KEY_ALPN = 8;
	private static final int KEY_TIE_BREAKER = 9;
	private static final int KEY_REASON_CODE = 10;
	private static final int KEY_CREATED_AT = 11;

	private static final int MAX_CANDIDATES = 64;
	private static final BigInteger MAX_UNSIGNED_LONG = BigInteger.ONE.shiftLeft(64).subtract(BigInteger.ONE);

	private static final CBORFactory CBOR_FACTORY = new CBORFactory();

	private SignalCodec() {
	}

	/**
	 * Encodes a {@link SignalMessage} into compact CBOR bytes.
	 *
	 * @param message signaling message to encode
	 * @return CBOR wire bytes
	 * @throws ChannelException if CBOR serialization fails
	 */
	public static byte[] encode(SignalMessage message) throws ChannelException {
		Objects.requireNonNull(message, "message");
		try {
			ByteArrayOutputStream baos = new ByteArrayOutputStream(256);
			try (CBORGenerator gen = CBOR_FACTORY.createGenerator(baos)) {
				int entries = 3; // version, type, sessionId
				if (message.getIceUfrag() != null) {
					entries++;
				}
				if (message.getIcePassword() != null) {
					entries++;
				}
				if (message.getCertFingerprint() != null) {
					entries++;
				}
				if (!message.getCandidates().isEmpty()) {
					entries++;
				}
				if (message.isEndOfCandidates()) {
					entries++;
				}
				String alpn = message.getAlpn();
				if (alpn != null && !alpn.equals(SignalMessage.DEFAULT_ALPN)) {
					entries++;
				}
				if (message.getTieBreaker() != 0L) {
					entries++;
				}
				if (message.getReasonCode() != 0) {
					entries++;
				}
				if (message.getCreatedAt() != 0L) {
					entries++;
				}

				gen.writeStartObject(message, entries);

				gen.writeFieldId(KEY_VERSION);
				gen.writeNumber(message.getVersion());

				gen.writeFieldId(KEY_TYPE);
				gen.writeNumber(message.getType().wireCode());

				gen.writeFieldId(KEY_SESSION_ID);
				gen.writeString(message.getSessionId());

				String ufrag = message.getIceUfrag();
				if (ufrag != null) {
					gen.writeFieldId(KEY_ICE_UFRAG);
					gen.writeString(ufrag);
				}

				String password = message.getIcePassword();
				if (password != null) {
					gen.writeFieldId(KEY_ICE_PASSWORD);
					gen.writeString(password);
				}

				byte[] fp = message.getCertFingerprint();
				if (fp != null) {
					gen.writeFieldId(KEY_CERT_FINGERPRINT);
					gen.writeBinary(fp);
				}

				List<SignalCandidate> candidates = message.getCandidates();
				if (!candidates.isEmpty()) {
					gen.writeFieldId(KEY_CANDIDATES);
					gen.writeStartArray(candidates, candidates.size());
					for (SignalCandidate c : candidates) {
						gen.writeBinary(c.pack());
					}
					gen.writeEndArray();
				}

				if (message.isEndOfCandidates()) {
					gen.writeFieldId(KEY_END_OF_CANDIDATES);
					gen.writeBoolean(true);
				}

				if (alpn != null && !alpn.equals(SignalMessage.DEFAULT_ALPN)) {
					gen.writeFieldId(KEY_ALPN);
					gen.writeString(alpn);
				}

				if (message.getTieBreaker() != 0L) {
					if (message.getTieBreaker() < 0L) {
						throw new ChannelException(ChannelException.ErrorCode.SIGNALING_ERROR,
								"Outbound tieBreaker must be a non-negative 63-bit integer");
					}
					gen.writeFieldId(KEY_TIE_BREAKER);
					gen.writeNumber(message.getTieBreaker());
				}

				if (message.getReasonCode() != 0) {
					gen.writeFieldId(KEY_REASON_CODE);
					gen.writeNumber(message.getReasonCode());
				}

				if (message.getCreatedAt() != 0L) {
					gen.writeFieldId(KEY_CREATED_AT);
					gen.writeNumber(message.getCreatedAt());
				}

				gen.writeEndObject();
			}
			return baos.toByteArray();
		} catch (IOException e) {
			throw new ChannelException(ChannelException.ErrorCode.SIGNALING_ERROR,
					"Failed to encode signaling message: " + e.getMessage(), e);
		}
	}

	/**
	 * Decodes a compact CBOR {@link SignalMessage}.
	 *
	 * @param cbor CBOR bytes
	 * @return decoded {@link SignalMessage}
	 * @throws ChannelException if decoding or validation fails
	 */
	public static SignalMessage decode(byte[] cbor) throws ChannelException {
		Objects.requireNonNull(cbor, "cbor");
		if (cbor.length == 0) {
			throw new ChannelException(ChannelException.ErrorCode.SIGNALING_ERROR,
					"Empty signaling payload");
		}
		try (CBORParser parser = CBOR_FACTORY.createParser(cbor)) {
			if (parser.nextToken() != JsonToken.START_OBJECT) {
				throw new ChannelException(ChannelException.ErrorCode.SIGNALING_ERROR,
						"Signaling payload must be a CBOR map");
			}

			int version = 0;
			SignalType type = null;
			String sessionId = null;
			String ufrag = null;
			String password = null;
			byte[] fingerprint = null;
			List<SignalCandidate> candidates = new ArrayList<>();
			boolean endOfCandidates = false;
			String alpn = null;
			long tieBreaker = 0L;
			int reasonCode = 0;
			long createdAt = 0L;

			while (parser.nextToken() != JsonToken.END_OBJECT) {
				if (parser.currentToken() != JsonToken.FIELD_NAME) {
					throw new ChannelException(ChannelException.ErrorCode.SIGNALING_ERROR,
							"Expected integer map key in signaling CBOR");
				}
				int key;
				try {
					key = Integer.parseInt(parser.currentName());
				} catch (NumberFormatException e) {
					// Unknown non-integer key: skip forward-compatibly.
					parser.nextToken();
					parser.skipChildren();
					continue;
				}
				JsonToken val = parser.nextToken();
				switch (key) {
					case KEY_VERSION -> {
						expectToken(val, JsonToken.VALUE_NUMBER_INT, "version");
						version = parser.getIntValue();
					}
					case KEY_TYPE -> {
						expectToken(val, JsonToken.VALUE_NUMBER_INT, "type");
						type = SignalType.fromWireCode(parser.getIntValue());
					}
					case KEY_SESSION_ID -> {
						expectToken(val, JsonToken.VALUE_STRING, "sessionId");
						sessionId = parser.getText();
					}
					case KEY_ICE_UFRAG -> {
						expectToken(val, JsonToken.VALUE_STRING, "iceUfrag");
						ufrag = parser.getText();
					}
					case KEY_ICE_PASSWORD -> {
						expectToken(val, JsonToken.VALUE_STRING, "icePassword");
						password = parser.getText();
					}
					case KEY_CERT_FINGERPRINT -> {
						expectToken(val, JsonToken.VALUE_EMBEDDED_OBJECT, "certFingerprint");
						fingerprint = parser.getBinaryValue();
					}
					case KEY_CANDIDATES -> {
						expectToken(val, JsonToken.START_ARRAY, "candidates");
						while (parser.nextToken() != JsonToken.END_ARRAY) {
							if (candidates.size() >= MAX_CANDIDATES) {
								throw new ChannelException(ChannelException.ErrorCode.SIGNALING_ERROR,
										"Too many candidates in signaling message");
							}
							expectToken(parser.currentToken(), JsonToken.VALUE_EMBEDDED_OBJECT, "candidate");
							candidates.add(SignalCandidate.unpack(parser.getBinaryValue()));
						}
					}
					case KEY_END_OF_CANDIDATES -> {
						if (val != JsonToken.VALUE_TRUE && val != JsonToken.VALUE_FALSE) {
							throw new ChannelException(ChannelException.ErrorCode.SIGNALING_ERROR,
									"Expected boolean for endOfCandidates");
						}
						endOfCandidates = parser.getBooleanValue();
					}
					case KEY_ALPN -> {
						expectToken(val, JsonToken.VALUE_STRING, "alpn");
						alpn = parser.getText();
					}
					case KEY_TIE_BREAKER -> {
						expectToken(val, JsonToken.VALUE_NUMBER_INT, "tieBreaker");
						BigInteger rawTie = parser.getBigIntegerValue();
						if (rawTie.signum() < 0 || rawTie.compareTo(MAX_UNSIGNED_LONG) > 0) {
							throw new ChannelException(ChannelException.ErrorCode.SIGNALING_ERROR,
									"tieBreaker must be an unsigned 64-bit integer");
						}
						tieBreaker = rawTie.longValue();
					}
					case KEY_REASON_CODE -> {
						expectToken(val, JsonToken.VALUE_NUMBER_INT, "reasonCode");
						reasonCode = parser.getIntValue();
					}
					case KEY_CREATED_AT -> {
						expectToken(val, JsonToken.VALUE_NUMBER_INT, "createdAt");
						createdAt = parser.getLongValue();
						if (createdAt < 0L) {
							throw new ChannelException(ChannelException.ErrorCode.SIGNALING_ERROR,
									"createdAt must be non-negative");
						}
					}
					default -> parser.skipChildren();
				}
			}

			if (version != SignalMessage.PROTOCOL_VERSION) {
				throw new ChannelException(ChannelException.ErrorCode.SIGNALING_ERROR,
						"Unsupported signaling protocol version: " + version);
			}
			if (type == null || sessionId == null) {
				throw new ChannelException(ChannelException.ErrorCode.SIGNALING_ERROR,
						"Missing required signaling fields (type/sessionId)");
			}

			SignalMessage.Builder builder = SignalMessage.builder(type, sessionId)
					.version(version)
					.candidates(candidates)
					.endOfCandidates(endOfCandidates)
					.alpn(alpn)
					.tieBreaker(tieBreaker)
					.reasonCode(reasonCode)
					.createdAt(createdAt);
			if (ufrag != null || password != null) {
				if (ufrag == null || password == null) {
					throw new ChannelException(ChannelException.ErrorCode.SIGNALING_ERROR,
							"Both iceUfrag and icePassword must be present together");
				}
				builder.iceCredentials(ufrag, password);
			}
			if (fingerprint != null) {
				builder.certFingerprint(fingerprint);
			}
			return builder.build();
		} catch (ChannelException e) {
			throw e;
		} catch (IllegalArgumentException | IOException e) {
			throw new ChannelException(ChannelException.ErrorCode.SIGNALING_ERROR,
					"Invalid signaling CBOR payload: " + e.getMessage(), e);
		}
	}

	private static void expectToken(JsonToken actual, JsonToken expected, String field) throws ChannelException {
		if (actual != expected) {
			throw new ChannelException(ChannelException.ErrorCode.SIGNALING_ERROR,
					"Unexpected CBOR token for " + field + ": " + actual);
		}
	}
}
