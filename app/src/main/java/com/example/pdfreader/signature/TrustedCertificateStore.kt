package com.example.pdfreader.signature

import android.content.Context
import java.io.ByteArrayInputStream
import java.security.cert.CertificateFactory
import java.security.cert.TrustAnchor
import java.security.cert.X509Certificate
import java.util.Base64

/** Certificates the user chose to trust, kept in app-private storage (never shared or synced). */
class TrustedCertificateStore(context: Context) {
    private val sp = context.getSharedPreferences("trusted_certs", Context.MODE_PRIVATE)

    fun list(): List<CertificateInfo> = sp.all.values
        .mapNotNull { (it as? String)?.let(::decode) }
        .map { CertificateInfo.of(it) }
        .sortedBy { it.name.lowercase() }

    fun add(cert: X509Certificate) {
        sp.edit().putString(CertificateInfo.fingerprintOf(cert), Base64.getEncoder().encodeToString(cert.encoded)).apply()
    }

    fun remove(fingerprint: String) {
        sp.edit().remove(fingerprint).apply()
    }

    fun anchors(): Set<TrustAnchor> = list().map { TrustAnchor(it.certificate, null) }.toSet()

    private fun decode(b64: String): X509Certificate? = runCatching {
        CertificateFactory.getInstance("X.509")
            .generateCertificate(ByteArrayInputStream(Base64.getDecoder().decode(b64))) as X509Certificate
    }.getOrNull()
}
