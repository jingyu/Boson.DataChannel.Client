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

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

import io.bosonnetwork.BosonException;
import io.bosonnetwork.Id;
import io.bosonnetwork.crypto.Signature;

class ChannelCertificateTest {
	@Test
	void generatesCompactSelfSignedEcdsaCertificateWithSha256Fingerprint() throws Exception {
		ChannelCertificate cert = ChannelCertificate.generate();
		assertEquals(32, cert.getSha256Fingerprint().length);
		assertArrayEquals(ChannelCertificate.sha256(cert.getCertDer()), cert.getSha256Fingerprint());
		assertTrue(cert.getCertDer().length < 1024,
				"Compact ECDSA P-256 cert should fit comfortably in QUIC Initial anti-amplification budget");
	}

	@Test
	void verifiesBosonEd25519IdentityBindingAndRejectsMismatches() throws Exception {
		Signature.KeyPair aliceKey = Signature.KeyPair.random();
		Signature.KeyPair bobKey = Signature.KeyPair.random();
		Id aliceId = Id.of(aliceKey.publicKey().bytes());
		Id bobId = Id.of(bobKey.publicKey().bytes());

		ChannelCertificate boundCert = ChannelCertificate.generate(aliceKey.privateKey());
		assertDoesNotThrow(() -> ChannelCertificate.verifyPeerIdentityBinding(boundCert.getCertDer(), aliceId));

		ChannelException wrongPeer = assertThrows(ChannelException.class,
				() -> ChannelCertificate.verifyPeerIdentityBinding(boundCert.getCertDer(), bobId));
		assertTrue(wrongPeer instanceof BosonException);
		assertFalse(RuntimeException.class.isAssignableFrom(ChannelException.class));
		assertEquals(ChannelException.ErrorCode.AUTH_FAILED, wrongPeer.getCode());

		ChannelCertificate unboundCert = ChannelCertificate.generate();
		ChannelException missingBinding = assertThrows(ChannelException.class,
				() -> ChannelCertificate.verifyPeerIdentityBinding(unboundCert.getCertDer(), aliceId));
		assertEquals(ChannelException.ErrorCode.AUTH_FAILED, missingBinding.getCode());

		ChannelException emptyDer = assertThrows(ChannelException.class,
				() -> ChannelCertificate.verifyPeerIdentityBinding(new byte[0], aliceId));
		assertEquals(ChannelException.ErrorCode.AUTH_FAILED, emptyDer.getCode());
	}
}
