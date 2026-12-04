package com.example.pdfreader.signature

import android.content.Context
import android.net.Uri
import android.os.ParcelFileDescriptor
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.io.IOException
import java.io.RandomAccessFile
import java.security.KeyStore
import java.security.cert.TrustAnchor
import java.security.cert.X509Certificate

/** Android glue for [SignatureVerifier]: opens the document and supplies the device's trusted CAs. */
object SignatureChecker {

    /** Returns the signatures found in the document (empty if none, or if the file can't be read). */
    suspend fun check(context: Context, uri: Uri): List<SignatureResult> = withContext(Dispatchers.IO) {
        try {
            run(context, uri)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            emptyList()
        }
    }

    private fun run(context: Context, uri: Uri): List<SignatureResult> {
        val anchors = lazy { deviceTrustAnchors() + TrustedCertificateStore(context).anchors() }

        // Normal case: a seekable descriptor, so the file is read in place with no copy.
        try {
            val pfd = context.contentResolver.openFileDescriptor(uri, "r")
            if (pfd != null) {
                // AutoCloseInputStream owns (and closes) the descriptor.
                ParcelFileDescriptor.AutoCloseInputStream(pfd).use { input ->
                    val ch = input.channel
                    if (ch.size() > 0) return SignatureVerifier.verifyAll(ch, anchors)
                }
            }
        } catch (e: IOException) {
            // Not seekable (e.g. some providers hand out pipes): fall through to the copy below.
        }

        // Fallback: copy to a private temp file, check it, and always delete it.
        val tmp = File.createTempFile("sigcheck", ".pdf", context.cacheDir)
        try {
            val copied = context.contentResolver.openInputStream(uri)?.use { input ->
                tmp.outputStream().use { input.copyTo(it) }
                true
            } ?: false
            if (!copied) return emptyList()
            RandomAccessFile(tmp, "r").use { return SignatureVerifier.verifyAll(it.channel, anchors) }
        } finally {
            tmp.delete()
        }
    }

    /** Certificate authorities trusted by this device (system store, plus any the user installed in Android). */
    private fun deviceTrustAnchors(): Set<TrustAnchor> = runCatching {
        val store = KeyStore.getInstance("AndroidCAStore").apply { load(null) }
        store.aliases().toList()
            .mapNotNull { alias -> (store.getCertificate(alias) as? X509Certificate)?.let { TrustAnchor(it, null) } }
            .toSet()
    }.getOrDefault(emptySet())
}
