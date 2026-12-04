package com.example.pdfreader.signature

import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x500.style.BCStyle
import org.bouncycastle.asn1.x500.style.IETFUtils
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder
import java.security.MessageDigest
import java.security.cert.X509Certificate
import java.util.Date

/** What the user needs to see before deciding to trust a certificate. */
data class CertificateInfo(
    val certificate: X509Certificate,
    val name: String,
    val organization: String?,
    /** SHA-256 of the certificate, as AB:CD:... (compare with the issuer's published value). */
    val fingerprint: String,
    val validUntil: Date,
    val selfSigned: Boolean,
) {
    companion object {
        fun of(cert: X509Certificate): CertificateInfo {
            val subject = JcaX509CertificateHolder(cert).subject
            return CertificateInfo(
                certificate = cert,
                name = subject.first(BCStyle.CN) ?: subject.first(BCStyle.O) ?: "Unnamed certificate",
                organization = subject.first(BCStyle.O),
                fingerprint = fingerprintOf(cert),
                validUntil = cert.notAfter,
                selfSigned = cert.subjectX500Principal == cert.issuerX500Principal,
            )
        }

        fun fingerprintOf(cert: X509Certificate): String =
            MessageDigest.getInstance("SHA-256").digest(cert.encoded)
                .joinToString(":") { "%02X".format(it) }
    }
}

internal fun X500Name.first(oid: ASN1ObjectIdentifier): String? =
    getRDNs(oid).firstOrNull()?.first?.value?.let { IETFUtils.valueToString(it) }?.takeIf { it.isNotBlank() }
