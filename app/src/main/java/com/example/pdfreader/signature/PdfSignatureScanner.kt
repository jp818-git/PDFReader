package com.example.pdfreader.signature

import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.util.Calendar
import java.util.Date
import java.util.GregorianCalendar
import java.util.TimeZone

/** One signature found in the file, before any cryptographic checking. */
internal class RawSignature(
    /** The PDF /ByteRange: [offset1, length1, offset2, length2]. */
    val byteRange: LongArray,
    /** Decoded bytes of the /Contents hex string (a DER/BER CMS blob, zero-padded). */
    val contents: ByteArray,
    val reason: String?,
    val location: String?,
    val signedAt: Date?,
)

/**
 * Finds digital signatures by looking for /ByteRange entries in the raw file.
 *
 * Signature dictionaries can't live inside compressed object streams (the signer needs their
 * exact bytes), so a raw scan is reliable and avoids parsing the whole PDF. Each candidate is
 * validated strictly (range sanity, <hex> gap), so stray "/ByteRange" text is ignored.
 * The file is read in chunks, so large PDFs don't need to fit in memory.
 */
internal object PdfSignatureScanner {

    private val KEY = "/ByteRange".toByteArray(Charsets.ISO_8859_1)
    private const val CHUNK = 1 shl 20
    private const val MAX_CONTENTS_BYTES = 4L shl 20 // 4 MiB of hex: far larger than any real signature
    private const val META_WINDOW = 4096

    private val RANGE_RE = Regex("""\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*]""")
    private val OBJ_RE = Regex("""\d+\s+\d+\s+obj\b""")

    fun scan(ch: FileChannel): List<RawSignature> {
        val size = ch.size()
        val out = ArrayList<RawSignature>()
        val seen = HashSet<List<Long>>()
        for (pos in findAll(ch, size)) {
            parseAt(ch, size, pos)?.let { if (seen.add(it.byteRange.toList())) out += it }
        }
        return out.sortedBy { it.byteRange[2] + it.byteRange[3] }
    }

    /** Offsets of every "/ByteRange" in the file. */
    private fun findAll(ch: FileChannel, size: Long): List<Long> {
        val hits = ArrayList<Long>()
        val buf = ByteBuffer.allocate(CHUNK + KEY.size)
        var base = 0L
        while (base < size) {
            buf.clear()
            // A positional read may return fewer bytes than asked for, so fill the buffer fully.
            while (buf.hasRemaining()) {
                val r = ch.read(buf, base + buf.position())
                if (r <= 0) break
            }
            val n = buf.position()
            if (n < KEY.size) break
            val a = buf.array()
            for (i in 0..n - KEY.size) {
                if (a[i] == KEY[0] && matchesAt(a, i)) hits += base + i
            }
            if (base + n >= size) break
            // Overlap by KEY.size - 1 so a key split across two chunks is still found.
            base += n - KEY.size + 1
        }
        return hits.distinct()
    }

    private fun matchesAt(a: ByteArray, i: Int): Boolean {
        for (k in KEY.indices) if (a[i + k] != KEY[k]) return false
        return true
    }

    private fun parseAt(ch: FileChannel, size: Long, pos: Long): RawSignature? {
        val head = readText(ch, pos, 200, size)
        val m = RANGE_RE.find(head) ?: return null
        val v = m.groupValues.drop(1).map { it.toLongOrNull() ?: return null }
        val (off1, len1, off2, len2) = v
        if (off1 != 0L || len1 <= 0 || off2 <= len1 || len2 < 0) return null
        if (off2 + len2 > size) return null
        val gap = off2 - len1
        if (gap < 4 || gap > MAX_CONTENTS_BYTES) return null

        val contents = decodeHexGap(ch, len1, gap.toInt()) ?: return null
        // A CMS signature starts with a DER SEQUENCE (0x30); legacy rsa_sha1 uses an OCTET STRING (0x04).
        if (contents.isEmpty() || (contents[0] != 0x30.toByte() && contents[0] != 0x04.toByte())) return null

        // Gather the signature dictionary text on either side of the /Contents hex, avoiding the hex itself.
        val before = readText(ch, maxOf(0L, len1 - META_WINDOW), (len1 - maxOf(0L, len1 - META_WINDOW)).toInt(), size)
        val after = readText(ch, off2, minOf(META_WINDOW.toLong(), size - off2).toInt(), size)
        val beforeDict = before.substring(OBJ_RE.findAll(before).lastOrNull()?.range?.last?.plus(1) ?: 0)
        val afterDict = after.substringBefore("endobj")
        val dict = "$beforeDict $afterDict"

        // Document timestamps are not signatures (their /Contents is a timestamp token).
        if (Regex("""/SubFilter\s*/ETSI\.RFC3161""").containsMatchIn(dict) ||
            Regex("""/Type\s*/DocTimeStamp""").containsMatchIn(dict)
        ) return null

        return RawSignature(
            byteRange = longArrayOf(off1, len1, off2, len2),
            contents = contents,
            reason = stringValue(dict, "Reason"),
            location = stringValue(dict, "Location"),
            signedAt = stringValue(dict, "M")?.let(::parsePdfDate),
        )
    }

    private fun readText(ch: FileChannel, from: Long, len: Int, size: Long): String {
        val n = minOf(len.toLong(), size - from).toInt().coerceAtLeast(0)
        if (n == 0) return ""
        val buf = ByteBuffer.allocate(n)
        var read = 0
        while (read < n) {
            val r = ch.read(buf, from + read)
            if (r <= 0) break
            read += r
        }
        return String(buf.array(), 0, read, Charsets.ISO_8859_1)
    }

    /** Reads the gap between the two signed ranges and decodes the hex inside <...>. */
    private fun decodeHexGap(ch: FileChannel, from: Long, len: Int): ByteArray? {
        val buf = ByteBuffer.allocate(len)
        var read = 0
        while (read < len) {
            val r = ch.read(buf, from + read)
            if (r <= 0) return null
            read += r
        }
        val a = buf.array()
        val lt = a.indexOf('<'.code.toByte())
        val gt = a.lastIndexOf('>'.code.toByte())
        if (lt < 0 || gt <= lt) return null
        val out = java.io.ByteArrayOutputStream((gt - lt) / 2)
        var hi = -1
        for (i in lt + 1 until gt) {
            val c = a[i].toInt().toChar()
            if (c == ' ' || c == '\n' || c == '\r' || c == '\t') continue
            val d = Character.digit(c, 16)
            if (d < 0) return null
            if (hi < 0) hi = d else { out.write(hi * 16 + d); hi = -1 }
        }
        if (hi >= 0) out.write(hi * 16) // odd digit count: PDF pads with an implied 0
        return out.toByteArray()
    }

    // ───────── tiny PDF string helpers (only what the signature dictionary needs) ─────────

    /** Value of `/Key (literal)` or `/Key <hex>` inside [dict], decoded to text, or null. */
    fun stringValue(dict: String, key: String): String? {
        val m = Regex("""/$key\s*([(<])""").find(dict) ?: return null
        val start = m.range.last + 1
        val bytes = if (m.groupValues[1] == "(") literal(dict, start) else hex(dict, start)
        return bytes?.let(::decodeText)?.takeIf { it.isNotBlank() && it.all { c -> c >= ' ' || c == '\n' || c == '\t' } }
    }

    private fun literal(s: String, start: Int): ByteArray? {
        val out = java.io.ByteArrayOutputStream()
        var depth = 1
        var i = start
        while (i < s.length) {
            val c = s[i]
            when {
                c == '\\' && i + 1 < s.length -> {
                    i++
                    when (val e = s[i]) {
                        'n' -> out.write('\n'.code)
                        'r' -> out.write('\r'.code)
                        't' -> out.write('\t'.code)
                        'b' -> out.write(8)
                        'f' -> out.write(12)
                        in '0'..'7' -> {
                            var v = e - '0'
                            var n = 1
                            while (n < 3 && i + 1 < s.length && s[i + 1] in '0'..'7') { i++; v = v * 8 + (s[i] - '0'); n++ }
                            out.write(v and 0xFF)
                        }
                        '\n' -> {}
                        '\r' -> if (i + 1 < s.length && s[i + 1] == '\n') i++
                        else -> out.write(e.code)
                    }
                }
                c == '(' -> { depth++; out.write(c.code) }
                c == ')' -> { depth--; if (depth == 0) return out.toByteArray(); out.write(c.code) }
                else -> out.write(c.code and 0xFF)
            }
            i++
        }
        return null
    }

    private fun hex(s: String, start: Int): ByteArray? {
        val end = s.indexOf('>', start)
        if (end < 0) return null
        val digits = s.substring(start, end).filter { !it.isWhitespace() }
        if (digits.any { Character.digit(it, 16) < 0 }) return null
        val padded = if (digits.length % 2 == 1) digits + "0" else digits
        return ByteArray(padded.length / 2) { padded.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
    }

    private fun decodeText(b: ByteArray): String = when {
        b.size >= 2 && b[0] == 0xFE.toByte() && b[1] == 0xFF.toByte() -> String(b, 2, b.size - 2, Charsets.UTF_16BE)
        b.size >= 3 && b[0] == 0xEF.toByte() && b[1] == 0xBB.toByte() && b[2] == 0xBF.toByte() ->
            String(b, 3, b.size - 3, Charsets.UTF_8)
        else -> String(b, Charsets.ISO_8859_1) // PDFDocEncoding is close enough for display
    }

    /** PDF date: D:YYYYMMDDHHmmSSOHH'mm' (everything after the year is optional). */
    fun parsePdfDate(s: String): Date? {
        val m = Regex("""D:(\d{4})(\d{2})?(\d{2})?(\d{2})?(\d{2})?(\d{2})?(?:([+\-Z])(\d{2})?'?(\d{2})?'?)?""")
            .find(s.trim()) ?: return null
        val g = m.groupValues
        fun n(i: Int, d: Int) = g[i].toIntOrNull() ?: d
        val sign = g[7]
        val offsetMin = if (sign == "+" || sign == "-") {
            (n(8, 0) * 60 + n(9, 0)) * (if (sign == "-") -1 else 1)
        } else 0
        return runCatching {
            GregorianCalendar(TimeZone.getTimeZone("UTC")).apply {
                isLenient = false
                clear()
                set(n(1, 1970), n(2, 1) - 1, n(3, 1), n(4, 0), n(5, 0), n(6, 0))
                add(Calendar.MINUTE, -offsetMin)
            }.time
        }.getOrNull()
    }
}
