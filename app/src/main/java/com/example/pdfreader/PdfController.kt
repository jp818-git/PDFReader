package com.example.pdfreader

import android.content.Context
import android.graphics.Bitmap
import android.graphics.Color
import android.net.Uri
import android.os.ParcelFileDescriptor
import android.util.LruCache
import com.shockwave.pdfium.PdfDocument
import com.shockwave.pdfium.PdfiumCore
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.DelicateCoroutinesApi
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.GlobalScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.io.File
import java.io.IOException

/** Thrown when a PDF needs a password. [wrong] = true if a password was supplied but didn't work. */
class PasswordException(val wrong: Boolean) : IOException("Password required")

/**
 * Wraps PDFium (via com.github.barteksc:pdfium-android).
 * PDFium isn't thread-safe, so every call goes through a mutex.
 */
class PdfController private constructor(
    private val core: PdfiumCore,
    private val pfd: ParcelFileDescriptor,
    private val doc: PdfDocument,
) {
    val pageCount: Int = core.getPageCount(doc)

    private val lock = Mutex()
    private var closed = false

    // Bitmap cache: up to 1/8 of the app heap, max 96 MB
    private val cache = object : LruCache<String, Bitmap>(
        (Runtime.getRuntime().maxMemory() / 8).toInt().coerceAtMost(96 * 1024 * 1024)
    ) {
        override fun sizeOf(key: String, value: Bitmap) = value.byteCount
    }

    /** Page height/width ratio. */
    suspend fun ratio(index: Int): Float = withContext(Dispatchers.IO) {
        lock.withLock {
            if (closed) return@withLock 1.414f
            val s = core.getPageSize(doc, index)
            if (s.width > 0 && s.height > 0) s.height.toFloat() / s.width else 1.414f
        }
    }

    /** Renders a page at the given pixel width. Returns null on failure. */
    suspend fun render(index: Int, widthPx: Int): Bitmap? {
        val key = "$index@$widthPx"
        cache.get(key)?.let { return it }
        return try {
            withContext(Dispatchers.IO) {
                lock.withLock {
                    if (closed) return@withLock null
                    core.openPage(doc, index)
                    val size = core.getPageSize(doc, index)
                    val h = if (size.width > 0) {
                        (widthPx.toLong() * size.height / size.width).toInt().coerceAtLeast(1)
                    } else {
                        (widthPx * 1.414f).toInt()
                    }
                    val bmp = Bitmap.createBitmap(widthPx, h, Bitmap.Config.ARGB_8888)
                    bmp.eraseColor(Color.WHITE)
                    core.renderPageBitmap(doc, bmp, index, 0, 0, widthPx, h)
                    cache.put(key, bmp)
                    bmp
                }
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            null
        } catch (e: OutOfMemoryError) {
            cache.evictAll()
            null
        }
    }

    @OptIn(DelicateCoroutinesApi::class)
    fun close() {
        GlobalScope.launch(Dispatchers.IO) {
            lock.withLock {
                if (closed) return@withLock
                closed = true
                runCatching { core.closeDocument(doc) }
                runCatching { pfd.close() }
                cache.evictAll()
            }
        }
    }

    companion object {
        /**
         * Blocking: call from a background dispatcher.
         * Throws [PasswordException] if a password is needed/wrong, or IOException with a friendly message.
         * The password is used once to open the file and is never stored.
         */
        fun open(context: Context, uri: Uri, password: String? = null): PdfController {
            val core = PdfiumCore(context.applicationContext)

            val pfd = context.contentResolver.openFileDescriptor(uri, "r")
                ?: throw IOException("Couldn't open this file.")
            try {
                return create(core, pfd, password)
            } catch (e: PasswordException) {
                pfd.close()
                throw e
            } catch (e: Exception) {
                pfd.close()
            }

            // Fallback: some providers give non-seekable streams. Copy to cache and retry.
            try {
                val tmp = File(context.cacheDir, "open.pdf")
                context.contentResolver.openInputStream(uri)?.use { input ->
                    tmp.outputStream().use { input.copyTo(it) }
                } ?: throw IOException("Couldn't open this file.")
                val pfd2 = ParcelFileDescriptor.open(tmp, ParcelFileDescriptor.MODE_READ_ONLY)
                return try {
                    create(core, pfd2, password)
                } catch (e: Exception) {
                    pfd2.close()
                    throw e
                }
            } catch (e: PasswordException) {
                throw e
            } catch (e: Exception) {
                throw IOException("This file is damaged or isn't a valid PDF.")
            }
        }

        private fun create(core: PdfiumCore, pfd: ParcelFileDescriptor, password: String?): PdfController {
            try {
                val d = if (password.isNullOrEmpty()) core.newDocument(pfd) else core.newDocument(pfd, password)
                return PdfController(core, pfd, d)
            } catch (e: IOException) {
                val looksLikePassword =
                    e.javaClass.simpleName.contains("Password", ignoreCase = true) ||
                            e.message?.contains("password", ignoreCase = true) == true
                if (looksLikePassword) throw PasswordException(wrong = !password.isNullOrEmpty())
                throw e
            }
        }
    }
}