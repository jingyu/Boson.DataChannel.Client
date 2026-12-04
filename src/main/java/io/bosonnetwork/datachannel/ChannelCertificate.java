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

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.cert.CertificateEncodingException;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.CertificateParsingException;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Collection;
import java.util.List;
import java.util.Objects;

import org.jspecify.annotations.Nullable;

import io.bosonnetwork.Id;
import io.bosonnetwork.crypto.CertUtil;
import io.bosonnetwork.crypto.CryptoException;
import io.bosonnetwork.crypto.PemKeyCertificate;
import io.bosonnetwork.crypto.Signature;

/**
 * Ephemeral self-signed ECDSA P-256 TLS certificate and private key for {@link PeerChannel}
 * mutual TLS handshakes, with SHA-256 leaf fingerprint calculation and optional Boson Ed25519
 * identity binding verification.
 */
public final class ChannelCertificate {
	private static final String DEFAULT_IP_SAN = "127.0.0.1";
	private static final String DEFAULT_HOST_SAN = "boson-datachannel.local";

	private final String certPem;
	private final String privateKeyPem;
	private final byte[] certDer;
	private final byte[] sha256Fingerprint;

	private ChannelCertificate(String certPem, String privateKeyPem, byte[] certDer, byte[] sha256Fingerprint) {
		this.certPem = certPem;
		this.privateKeyPem = privateKeyPem;
		this.certDer = certDer;
		this.sha256Fingerprint = sha256Fingerprint;
	}

	/**
	 * Generates a fresh ephemeral self-signed ECDSA P-256 certificate without a Boson Ed25519
	 * identity binding.
	 *
	 * @return a new {@link ChannelCertificate}
	 * @throws ChannelException if certificate generation fails
	 */
	public static ChannelCertificate generate() throws ChannelException {
		return generate(null);
	}

	/**
	 * Generates a fresh ephemeral self-signed ECDSA P-256 certificate, optionally embedding a
	 * Boson Ed25519 identity binding signed by {@code identityKey}.
	 *
	 * @param identityKey optional Ed25519 identity private key for {@code issuerAltName} binding
	 * @return a new {@link ChannelCertificate}
	 * @throws ChannelException if certificate generation fails
	 */
	public static ChannelCertificate generate(Signature.@Nullable PrivateKey identityKey) throws ChannelException {
		PemKeyCertificate pem;
		try {
			pem = CertUtil.certificateSelfSignedEcdsa(DEFAULT_IP_SAN, DEFAULT_HOST_SAN, false, identityKey);
		} catch (CryptoException e) {
			throw new ChannelException(ChannelException.ErrorCode.AUTH_FAILED,
					"Failed to generate ephemeral channel certificate: " + e.getMessage(), e);
		}
		return fromPem(pem.cert(), pem.privateKey());
	}

	/**
	 * Wraps an existing PEM-encoded certificate and private key, parsing the leaf certificate to
	 * compute its 32-byte SHA-256 DER fingerprint.
	 *
	 * @param certPem       PEM-encoded X.509 certificate
	 * @param privateKeyPem PEM-encoded PKCS#8 private key
	 * @return a {@link ChannelCertificate}
	 * @throws ChannelException if the certificate cannot be parsed
	 */
	public static ChannelCertificate fromPem(String certPem, String privateKeyPem) throws ChannelException {
		Objects.requireNonNull(certPem, "certPem");
		Objects.requireNonNull(privateKeyPem, "privateKeyPem");

		X509Certificate cert = parseCertificate(certPem.getBytes(StandardCharsets.US_ASCII));
		byte[] der;
		try {
			der = cert.getEncoded();
		} catch (CertificateEncodingException e) {
			throw new ChannelException(ChannelException.ErrorCode.AUTH_FAILED,
					"Failed to encode certificate as DER: " + e.getMessage(), e);
		}
		byte[] fp = sha256(der);
		return new ChannelCertificate(certPem, privateKeyPem, der, fp);
	}

	/** @return PEM-encoded X.509 certificate */
	public String getCertPem() {
		return certPem;
	}

	/** @return PEM-encoded private key */
	public String getPrivateKeyPem() {
		return privateKeyPem;
	}

	/** @return defensive copy of the leaf X.509 certificate DER bytes */
	public byte[] getCertDer() {
		return certDer.clone();
	}

	/** @return defensive copy of the 32-byte SHA-256 digest of the leaf X.509 DER bytes */
	public byte[] getSha256Fingerprint() {
		return sha256Fingerprint.clone();
	}

	/**
	 * Computes the 32-byte SHA-256 digest of a DER-encoded X.509 certificate.
	 *
	 * @param certDer DER-encoded certificate bytes
	 * @return 32-byte SHA-256 fingerprint
	 */
	public static byte[] sha256(byte[] certDer) {
		Objects.requireNonNull(certDer, "certDer");
		try {
			return MessageDigest.getInstance("SHA-256").digest(certDer);
		} catch (NoSuchAlgorithmException e) {
			throw new IllegalStateException("SHA-256 MessageDigest unavailable", e);
		}
	}

	/**
	 * Verifies that a peer's leaf DER certificate carries a valid Boson Ed25519 identity binding
	 * endorsing the certificate's public key for {@code expectedPeerId}.
	 *
	 * @param peerCertDer    DER-encoded leaf certificate returned by {@code Connection.peerCert()}
	 * @param expectedPeerId expected remote Boson peer ID
	 * @throws ChannelException with {@link ChannelException.ErrorCode#AUTH_FAILED} if missing,
	 *                          expired, mismatched, or cryptographically invalid
	 */
	public static void verifyPeerIdentityBinding(byte[] peerCertDer, Id expectedPeerId) throws ChannelException {
		Objects.requireNonNull(peerCertDer, "peerCertDer");
		Objects.requireNonNull(expectedPeerId, "expectedPeerId");
		if (peerCertDer.length == 0) {
			throw new ChannelException(ChannelException.ErrorCode.AUTH_FAILED,
					"Peer did not present a TLS certificate");
		}

		X509Certificate cert = parseCertificate(peerCertDer);
		try {
			cert.checkValidity();
		} catch (CertificateException e) {
			throw new ChannelException(ChannelException.ErrorCode.AUTH_FAILED,
					"Peer certificate is not currently valid: " + e.getMessage(), e);
		}

		CertUtil.IdentityBinding binding = extractIdentityBinding(cert);
		if (binding == null) {
			throw new ChannelException(ChannelException.ErrorCode.AUTH_FAILED,
					"Peer certificate does not carry a Boson Ed25519 identity binding");
		}

		if (!Arrays.equals(binding.publicKey(), expectedPeerId.bytesUnsafe())) {
			throw new ChannelException(ChannelException.ErrorCode.AUTH_FAILED,
					"Peer certificate identity binding does not match expected peer ID " + expectedPeerId);
		}

		byte[] spki = cert.getPublicKey().getEncoded();
		if (spki == null || spki.length == 0) {
			throw new ChannelException(ChannelException.ErrorCode.AUTH_FAILED,
					"Peer certificate has no encoded SubjectPublicKeyInfo");
		}

		boolean valid;
		try {
			valid = Signature.verify(binding.signedMessage(spki), binding.signature(),
					Signature.PublicKey.fromBytes(binding.publicKey()));
		} catch (RuntimeException e) {
			throw new ChannelException(ChannelException.ErrorCode.AUTH_FAILED,
					"Invalid peer certificate identity binding signature: " + e.getMessage(), e);
		}
		if (!valid) {
			throw new ChannelException(ChannelException.ErrorCode.AUTH_FAILED,
					"Peer certificate identity binding signature verification failed");
		}
	}

	private static X509Certificate parseCertificate(byte[] encoded) throws ChannelException {
		try {
			CertificateFactory cf = CertificateFactory.getInstance("X.509");
			return (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(encoded));
		} catch (CertificateException e) {
			throw new ChannelException(ChannelException.ErrorCode.AUTH_FAILED,
					"Failed to parse X.509 certificate: " + e.getMessage(), e);
		}
	}

	private static CertUtil.@Nullable IdentityBinding extractIdentityBinding(X509Certificate cert)
			throws ChannelException {
		Collection<List<?>> names;
		try {
			names = cert.getIssuerAlternativeNames();
		} catch (CertificateParsingException e) {
			throw new ChannelException(ChannelException.ErrorCode.AUTH_FAILED,
					"Malformed issuerAltName extension: " + e.getMessage(), e);
		}
		if (names == null) {
			return null;
		}

		CertUtil.IdentityBinding legacy = null;
		for (List<?> entry : names) {
			if (entry.size() >= 2 && entry.get(0) instanceof Integer && ((Integer) entry.get(0)) == 6
					&& entry.get(1) instanceof String) {
				String uri = (String) entry.get(1);
				CertUtil.IdentityBinding binding;
				try {
					binding = CertUtil.parseIdentityBinding(uri);
				} catch (IllegalArgumentException e) {
					throw new ChannelException(ChannelException.ErrorCode.AUTH_FAILED,
							"Malformed Boson identity binding URI: " + e.getMessage(), e);
				}
				if (binding == null) {
					continue;
				}
				if (!binding.legacy()) {
					return binding;
				}
				if (legacy == null) {
					legacy = binding;
				}
			}
		}
		return legacy;
	}
}
