package com.example.pdfreader.signature

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.io.RandomAccessFile
import java.nio.channels.FileChannel
import java.security.cert.CertificateFactory
import java.security.cert.TrustAnchor
import java.security.cert.X509Certificate
import java.util.Date

/**
 * Runs the verifier against real PDFs signed with pyHanko (see src/test/resources/signatures).
 * The test PKI is: Example Root CA -> Example Issuing CA -> Alice / Carol / Bob (ECDSA).
 * "Self Signed Sam" is a stand-alone self-signed certificate.
 */
class SignatureVerifierTest {

    private val open = mutableListOf<RandomAccessFile>()
    private val temps = mutableListOf<File>()

    @After
    fun cleanUp() {
        open.forEach { runCatching { it.close() } }
        temps.forEach { it.delete() }
    }

    private fun channel(name: String): FileChannel {
        val f = File.createTempFile("sigtest", ".pdf").also { temps += it }
        javaClass.getResourceAsStream("/signatures/$name")!!.use { i -> f.outputStream().use { i.copyTo(it) } }
        return RandomAccessFile(f, "r").also { open += it }.channel
    }

    private fun anchor(pem: String): TrustAnchor {
        val cert = javaClass.getResourceAsStream("/signatures/$pem")!!.use {
            CertificateFactory.getInstance("X.509").generateCertificate(it) as X509Certificate
        }
        return TrustAnchor(cert, null)
    }

    private val root get() = setOf(anchor("root.pem"))

    private fun verify(name: String, anchors: Set<TrustAnchor> = root, now: Date = Date()) =
        SignatureVerifier.verifyAll(channel(name), anchors, now)

    @Test fun unsignedFileHasNoSignatures() {
        assertTrue(verify("unsigned.pdf").isEmpty())
    }

    @Test fun strayByteRangeTextIsIgnored() {
        assertTrue(verify("fake_byterange.pdf").isEmpty())
    }

    @Test fun validSignatureWithEmbeddedIntermediate() {
        val s = verify("valid_chain_rsa.pdf").single()
        assertEquals(Verdict.VALID, s.verdict)
        assertEquals(Integrity.INTACT, s.integrity)
        assertEquals(Coverage.WHOLE_FILE, s.coverage)
        assertEquals(Identity.TRUSTED, s.identity)
        assertEquals("Alice Example", s.signerName)
        assertEquals("Example Corp", s.signerOrganization)
        assertEquals("Example Issuing CA", s.issuerName)
        assertEquals("I approve this document", s.reason)
        assertEquals("Chennai, \u092d\u093e\u0930\u0924", s.location) // UTF-16BE string decoded
        assertFalse(s.weakDigest)
        val age = Math.abs(System.currentTimeMillis() - s.signedAt!!.time)
        assertTrue("signing time should be recent", age < 24 * 3600 * 1000L)
    }

    @Test fun ecdsaSignatureIsValid() {
        val s = verify("valid_ecdsa.pdf").single()
        assertEquals(Verdict.VALID, s.verdict)
        assertEquals("Bob EC", s.signerName)
    }

    @Test fun unknownRootIsIntactButUntrusted() {
        val s = verify("valid_chain_rsa.pdf", anchors = emptySet()).single()
        assertEquals(Verdict.CAUTION, s.verdict)
        assertEquals(Integrity.INTACT, s.integrity)
        assertEquals(Identity.UNTRUSTED, s.identity)
    }

    @Test fun differentRootDoesNotTrust() {
        val s = verify("valid_chain_rsa.pdf", anchors = setOf(anchor("selfsigned.pem"))).single()
        assertEquals(Identity.UNTRUSTED, s.identity)
    }

    @Test fun tamperedDocumentIsInvalid() {
        val s = verify("tampered.pdf").single()
        assertEquals(Verdict.INVALID, s.verdict)
        assertEquals(Integrity.ALTERED, s.integrity)
        assertNull(s.identity) // identity is only judged for intact signatures
    }

    @Test fun selfSignedIsFlaggedUnlessUserTrustsIt() {
        val flagged = verify("self_signed.pdf", anchors = emptySet()).single()
        assertEquals(Verdict.CAUTION, flagged.verdict)
        assertEquals(Identity.SELF_SIGNED, flagged.identity)

        val trusted = verify("self_signed.pdf", anchors = setOf(anchor("selfsigned.pem"))).single()
        assertEquals(Verdict.VALID, trusted.verdict)
        assertEquals(Identity.TRUSTED, trusted.identity)
    }

    @Test fun firstOfTwoSignaturesCoversOnlyAnEarlierVersion() {
        val all = verify("two_signatures.pdf")
        assertEquals(listOf(1, 2), all.map { it.index })
        assertEquals(listOf("Alice Example", "Carol Second"), all.map { it.signerName })

        val first = all[0]
        assertEquals(Integrity.INTACT, first.integrity)
        assertEquals(Coverage.EARLIER_VERSION, first.coverage)
        assertEquals(Verdict.CAUTION, first.verdict)

        val second = all[1]
        assertEquals(Coverage.WHOLE_FILE, second.coverage)
        assertEquals(Verdict.VALID, second.verdict)
        assertEquals(Verdict.CAUTION, all.overallVerdict())
    }

    @Test fun trailingWhitespaceIsNotTreatedAsAChange() {
        val s = verify("trailing_whitespace.pdf").single()
        assertEquals(Coverage.WHOLE_FILE, s.coverage)
        assertEquals(Verdict.VALID, s.verdict)
    }

    @Test fun contentAppendedAfterSigningIsReported() {
        val s = verify("trailing_data.pdf").single()
        assertEquals(Integrity.INTACT, s.integrity)
        assertEquals(Coverage.EARLIER_VERSION, s.coverage)
        assertEquals(Verdict.CAUTION, s.verdict)
    }

    @Test fun sha1DigestIsFlaggedWeak() {
        val s = verify("sha1_digest.pdf").single()
        assertTrue(s.weakDigest)
        assertEquals(Integrity.INTACT, s.integrity)
        assertEquals(Verdict.CAUTION, s.verdict)
    }

    @Test fun certificateThatExpiredAfterSigningIsReportedAsExpired() {
        val twelveYears = Date(System.currentTimeMillis() + 12L * 365 * 24 * 3600 * 1000)
        val s = verify("valid_chain_rsa.pdf", now = twelveYears).single()
        assertEquals(Integrity.INTACT, s.integrity)
        assertEquals(Identity.EXPIRED, s.identity)
        assertEquals(Verdict.CAUTION, s.verdict)
    }

    @Test fun overallVerdictIsTheWorstOne() {
        assertNotNull(verify("tampered.pdf").overallVerdict())
        assertEquals(Verdict.INVALID, verify("tampered.pdf").overallVerdict())
        assertEquals(Verdict.VALID, verify("valid_chain_rsa.pdf").overallVerdict())
        assertNull(verify("unsigned.pdf").overallVerdict())
    }

    @Test fun trustingTheOfferedCertificateMakesTheSignatureValid() {
        val before = verify("valid_chain_rsa.pdf", anchors = emptySet()).single()
        val offered = before.trustCandidate!!
        // The issuing authority (not the individual signer) is what gets offered.
        assertEquals("Example Issuing CA", offered.name)
        assertFalse(offered.selfSigned)

        val after = verify("valid_chain_rsa.pdf", anchors = setOf(TrustAnchor(offered.certificate, null))).single()
        assertEquals(Identity.TRUSTED, after.identity)
        assertEquals(Verdict.VALID, after.verdict)
        assertNull(after.trustCandidate)
    }

    @Test fun selfSignedCertificateIsOfferedItself() {
        val offered = verify("self_signed.pdf", anchors = emptySet()).single().trustCandidate!!
        assertEquals("Self Signed Sam", offered.name)
        assertTrue(offered.selfSigned)
    }

    @Test fun nothingIsOfferedForTamperedOrAlreadyTrustedSignatures() {
        assertNull(verify("tampered.pdf").single().trustCandidate)
        assertNull(verify("valid_chain_rsa.pdf").single().trustCandidate)
    }

    @Test fun fingerprintIsColonSeparatedSha256() {
        val fp = verify("self_signed.pdf", anchors = emptySet()).single().trustCandidate!!.fingerprint
        assertTrue(fp.matches(Regex("([0-9A-F]{2}:){31}[0-9A-F]{2}")))
    }
}
