package com.example.pdfreader.signature

import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.cms.CMSAttributes
import org.bouncycastle.asn1.cms.Time
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x500.style.BCStyle
import org.bouncycastle.cert.X509CertificateHolder
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cms.CMSProcessable
import org.bouncycastle.cms.CMSSignedData
import org.bouncycastle.cms.CMSSignerDigestMismatchException
import org.bouncycastle.cms.SignerInformation
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder
import org.bouncycastle.operator.DefaultAlgorithmNameFinder
import org.bouncycastle.util.Selector
import java.io.OutputStream
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.security.cert.CertPathBuilder
import java.security.cert.CertStore
import java.security.cert.CollectionCertStoreParameters
import java.security.cert.PKIXBuilderParameters
import java.security.cert.TrustAnchor
import java.security.cert.X509CertSelector
import java.security.cert.X509Certificate
import java.util.Date

/**
 * Checks the digital signatures in a PDF, entirely offline.
 *
 * What is checked: the signature maths over the signed bytes (so any edit is detected), whether the
 * signature covers the whole file, and whether the signer's certificate chains to one of [anchors].
 * What is NOT checked: revocation (OCSP/CRL), trusted timestamps, certificate policies/usage, and
 * whether changes made after signing were permitted by the document's certification level.
 *
 * Pure JVM (no Android classes) so it can be unit-tested on a development machine.
 */
object SignatureVerifier {

    fun verifyAll(ch: FileChannel, anchors: Set<TrustAnchor>, now: Date = Date()): List<SignatureResult> =
        verifyAll(ch, lazyOf(anchors), now)

    /** [anchors] is only evaluated if the file actually contains a signature to check. */
    fun verifyAll(ch: FileChannel, anchors: Lazy<Set<TrustAnchor>>, now: Date = Date()): List<SignatureResult> {
        val size = ch.size()
        return PdfSignatureScanner.scan(ch).mapIndexed { i, raw ->
            try {
                verifyOne(i + 1, ch, size, raw, anchors, now)
            } catch (e: Exception) {
                unsupported(i + 1, coverageOf(ch, size, raw), raw, e.javaClass.simpleName)
            }
        }
    }

    private fun verifyOne(
        index: Int, ch: FileChannel, size: Long, raw: RawSignature, anchors: Lazy<Set<TrustAnchor>>, now: Date,
    ): SignatureResult {
        val coverage = coverageOf(ch, size, raw)

        // Detached CMS only (adbe.pkcs7.detached / ETSI.CAdES.detached). Anything else is unsupported.
        val parsed = try {
            CMSSignedData(raw.contents)
        } catch (e: Exception) {
            return unsupported(index, coverage, raw, "Unrecognised signature format")
        }
        if (parsed.signedContent != null) {
            return unsupported(index, coverage, raw, "Legacy signature format (embedded digest)")
        }
        val cms = CMSSignedData(SignedRanges(ch, raw.byteRange), raw.contents)

        val signer: SignerInformation = cms.signerInfos.signers.firstOrNull()
            ?: return unsupported(index, coverage, raw, "No signer information")

        @Suppress("UNCHECKED_CAST")
        val holder: X509CertificateHolder = cms.certificates
            .getMatches(signer.sid as Selector<X509CertificateHolder>)
            .firstOrNull()
            ?: return unsupported(index, coverage, raw, "Signer certificate is not included")

        var problem: String? = null
        val integrity = try {
            if (signer.verify(JcaSimpleSignerInfoVerifierBuilder().build(holder))) Integrity.INTACT else Integrity.ALTERED
        } catch (e: CMSSignerDigestMismatchException) {
            Integrity.ALTERED
        } catch (e: Exception) {
            problem = e.message ?: e.javaClass.simpleName
            Integrity.UNREADABLE
        }

        val digestOid = signer.digestAlgOID
        val weak = digestOid in WEAK_DIGESTS
        val claimed = signingTime(signer) ?: raw.signedAt
        val subject = holder.subject
        val issuer = holder.issuer

        var identity: Identity? = null
        var candidate: CertificateInfo? = null
        if (integrity == Integrity.INTACT) {
            val converter = JcaX509CertificateConverter()
            val cert = converter.getCertificate(holder)
            val extras = cms.certificates.getMatches(null).map { converter.getCertificate(it) }.filter { it != cert }
            identity = evaluateIdentity(cert, extras, anchors.value, now, claimed)
            if (identity == Identity.UNTRUSTED || identity == Identity.SELF_SIGNED) {
                candidate = CertificateInfo.of(topOfChain(cert, extras))
            }
        }

        val verdict = when (integrity) {
            Integrity.ALTERED -> Verdict.INVALID
            Integrity.UNREADABLE -> Verdict.UNSUPPORTED
            Integrity.INTACT ->
                if (coverage == Coverage.WHOLE_FILE && identity == Identity.TRUSTED && !weak) Verdict.VALID
                else Verdict.CAUTION
        }

        return SignatureResult(
            index = index,
            verdict = verdict,
            integrity = integrity,
            coverage = coverage,
            identity = identity,
            signerName = subject.first(BCStyle.CN) ?: subject.first(BCStyle.O) ?: subject.toString(),
            signerOrganization = subject.first(BCStyle.O),
            issuerName = issuer.first(BCStyle.CN) ?: issuer.first(BCStyle.O),
            signedAt = claimed,
            reason = raw.reason,
            location = raw.location,
            digestAlgorithm = runCatching {
                DefaultAlgorithmNameFinder().getAlgorithmName(ASN1ObjectIdentifier(digestOid))
            }.getOrNull(),
            weakDigest = weak,
            problem = problem,
            trustCandidate = candidate,
        )
    }

    // ───────── identity / trust ─────────

    private fun evaluateIdentity(
        cert: X509Certificate, extras: List<X509Certificate>, anchors: Set<TrustAnchor>, now: Date, claimed: Date?,
    ): Identity {
        if (pathExists(cert, extras, anchors, now)) return Identity.TRUSTED
        val expired = now.after(cert.notAfter)
        // Chain was fine at the time the signer says they signed, but has lapsed since.
        if (expired && claimed != null && pathExists(cert, extras, anchors, claimed)) return Identity.EXPIRED
        if (now.before(cert.notBefore)) return Identity.NOT_YET_VALID
        return if (isSelfSigned(cert)) Identity.SELF_SIGNED else Identity.UNTRUSTED
    }

    /** Builds and validates a certificate path to a trust anchor as of [at]. Revocation is not checked. */
    private fun pathExists(cert: X509Certificate, extras: List<X509Certificate>, anchors: Set<TrustAnchor>, at: Date): Boolean {
        if (anchors.isEmpty()) return false
        return try {
            val params = PKIXBuilderParameters(anchors, X509CertSelector().apply { certificate = cert }).apply {
                isRevocationEnabled = false
                date = at
                addCertStore(CertStore.getInstance("Collection", CollectionCertStoreParameters(extras)))
            }
            CertPathBuilder.getInstance("PKIX").build(params)
            true
        } catch (e: Exception) {
            false
        }
    }

    private fun isSelfSigned(cert: X509Certificate): Boolean =
        cert.subjectX500Principal == cert.issuerX500Principal &&
            runCatching { cert.verify(cert.publicKey) }.isSuccess

    // ───────── helpers ─────────

    private val WEAK_DIGESTS = setOf(
        "1.3.14.3.2.26",        // SHA-1
        "1.2.840.113549.2.5",   // MD5
        "1.2.840.113549.2.2",   // MD2
    )

    private fun signingTime(signer: SignerInformation): Date? = runCatching {
        signer.signedAttributes?.get(CMSAttributes.signingTime)
            ?.attrValues?.getObjectAt(0)?.let { Time.getInstance(it).date }
    }.getOrNull()

    /** Follows embedded issuer certificates upwards; the best single certificate to offer for trust. */
    private fun topOfChain(start: X509Certificate, pool: List<X509Certificate>): X509Certificate {
        var cur = start
        repeat(10) {
            if (cur.subjectX500Principal == cur.issuerX500Principal) return cur
            val issuer = pool.firstOrNull {
                it != cur && it.subjectX500Principal == cur.issuerX500Principal &&
                    runCatching { cur.verify(it.publicKey) }.isSuccess
            } ?: return cur
            cur = issuer
        }
        return cur
    }

    private fun coverageOf(ch: FileChannel, size: Long, raw: RawSignature): Coverage {
        val end = raw.byteRange[2] + raw.byteRange[3]
        if (end >= size) return Coverage.WHOLE_FILE
        // Tolerate a few trailing whitespace/NUL bytes some tools append after the last %%EOF.
        val tail = size - end
        if (tail <= 64) {
            val buf = ByteBuffer.allocate(tail.toInt())
            var read = 0
            while (read < buf.capacity()) {
                val r = ch.read(buf, end + read)
                if (r <= 0) break
                read += r
            }
            if (read == buf.capacity() && buf.array().all { it == 0.toByte() || it == 9.toByte() || it == 10.toByte() || it == 13.toByte() || it == 32.toByte() }) {
                return Coverage.WHOLE_FILE
            }
        }
        return Coverage.EARLIER_VERSION
    }

    private fun unsupported(index: Int, coverage: Coverage, raw: RawSignature, problem: String) = SignatureResult(
        index = index,
        verdict = Verdict.UNSUPPORTED,
        integrity = Integrity.UNREADABLE,
        coverage = coverage,
        identity = null,
        signerName = null,
        signerOrganization = null,
        issuerName = null,
        signedAt = raw.signedAt,
        reason = raw.reason,
        location = raw.location,
        digestAlgorithm = null,
        weakDigest = false,
        problem = problem,
    )

    /** The two signed byte ranges of the file, streamed (never loaded whole) into the digest. */
    private class SignedRanges(private val ch: FileChannel, private val range: LongArray) : CMSProcessable {
        override fun write(out: OutputStream) {
            copy(range[0], range[1], out)
            copy(range[2], range[3], out)
        }

        override fun getContent(): Any = this

        private fun copy(from: Long, length: Long, out: OutputStream) {
            val buf = ByteBuffer.allocate(64 * 1024)
            var pos = from
            var left = length
            while (left > 0) {
                buf.clear()
                buf.limit(minOf(buf.capacity().toLong(), left).toInt())
                val n = ch.read(buf, pos)
                if (n <= 0) throw java.io.IOException("Unexpected end of file")
                out.write(buf.array(), 0, n)
                pos += n
                left -= n
            }
        }
    }
}
