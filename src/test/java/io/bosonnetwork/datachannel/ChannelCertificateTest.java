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

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Arrays;
import java.util.Base64;
import java.util.Date;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.Test;

import io.bosonnetwork.BosonException;
import io.bosonnetwork.Id;
import io.bosonnetwork.crypto.CertUtil;
import io.bosonnetwork.crypto.Signature;
import io.bosonnetwork.utils.Base58;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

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
        assertInstanceOf(BosonException.class, wrongPeer);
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

	@Test
	void rejectsLegacyOnlyIdentityBinding() throws Exception {
		var identity = Signature.KeyPair.random();
		var peerId = Id.of(identity.publicKey().bytes());
		var tlsKey = ecdsaKeyPair();
		byte[] cert = certificate(tlsKey, legacyBinding(identity, tlsKey.getPublic().getEncoded()));

		ChannelException error = assertThrows(ChannelException.class,
				() -> ChannelCertificate.verifyPeerIdentityBinding(cert, peerId));
		assertEquals(ChannelException.ErrorCode.AUTH_FAILED, error.getCode());
	}

	@Test
	void rejectsMalformedCertbindAlongsideLegacyBinding() throws Exception {
		var identity = Signature.KeyPair.random();
		var peerId = Id.of(identity.publicKey().bytes());
		var tlsKey = ecdsaKeyPair();
		byte[] cert = certificate(tlsKey, legacyBinding(identity, tlsKey.getPublic().getEncoded()),
				"boson:certbind:1:not-enough-fields");

		ChannelException error = assertThrows(ChannelException.class,
				() -> ChannelCertificate.verifyPeerIdentityBinding(cert, peerId));
		assertEquals(ChannelException.ErrorCode.AUTH_FAILED, error.getCode());
		assertInstanceOf(IllegalArgumentException.class, error.getCause());
	}

	@Test
	void acceptsValidCertbindAlongsideLegacyBinding() throws Exception {
		var identity = Signature.KeyPair.random();
		var peerId = Id.of(identity.publicKey().bytes());
		var tlsKey = ecdsaKeyPair();
		byte[] spki = tlsKey.getPublic().getEncoded();
		String certbind = CertUtil.formatCertBinding(identity.publicKey().bytes(),
				identity.privateKey().sign(CertUtil.certBindingMessage(spki)));
		String legacy = legacyBinding(identity, spki);
		byte[] cert = certificate(tlsKey, certbind, legacy);
		byte[] legacyFirst = certificate(tlsKey, legacy, certbind);

		assertDoesNotThrow(() -> ChannelCertificate.verifyPeerIdentityBinding(cert, peerId));
		assertDoesNotThrow(() -> ChannelCertificate.verifyPeerIdentityBinding(legacyFirst, peerId));
	}

	private static KeyPair ecdsaKeyPair() throws Exception {
		var generator = KeyPairGenerator.getInstance("EC");
		generator.initialize(new ECGenParameterSpec("secp256r1"));
		return generator.generateKeyPair();
	}

	private static byte[] certificate(KeyPair tlsKey, String... bindings) throws Exception {
		var subject = new X500Name("CN=localhost");
		Instant now = Instant.now();
		var builder = new JcaX509v3CertificateBuilder(subject, BigInteger.ONE,
				Date.from(now.minus(1, ChronoUnit.MINUTES)), Date.from(now.plus(1, ChronoUnit.DAYS)),
				subject, tlsKey.getPublic());
		GeneralName[] names = Arrays.stream(bindings)
				.map(uri -> new GeneralName(GeneralName.uniformResourceIdentifier, uri))
				.toArray(GeneralName[]::new);
		builder.addExtension(Extension.issuerAlternativeName, false, new GeneralNames(names));
		var signer = new JcaContentSignerBuilder("SHA256withECDSA").build(tlsKey.getPrivate());
		return builder.build(signer).getEncoded();
	}

	private static String legacyBinding(Signature.KeyPair identity, byte[] spki) {
		String signature = Base64.getUrlEncoder().withoutPadding().encodeToString(identity.privateKey().sign(spki));
		return "boson:ed25519:" + Base58.encode(identity.publicKey().bytes()) + ":" + signature;
	}
}
