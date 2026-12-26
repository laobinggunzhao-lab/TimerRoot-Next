package com.kpgc.timerroot.ota

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import org.tukaani.xz.XZInputStream

/** XZ/LZMA2 decoder used by update_engine REPLACE_XZ payload operations. */
object XzDecoder {

    /**
     * Decode one XZ stream, retaining at most [maxOutput] bytes. The previous
     * in-tree LZMA2 port could lose dictionary/state across valid chunk resets,
     * producing "match distance beyond decoded data" for valid Xiaomi payloads.
     */
    @JvmStatic
    @JvmOverloads
    @Throws(IOException::class)
    fun decode(input: ByteArray, maxOutput: Int = Int.MAX_VALUE, allowTruncated: Boolean = false): ByteArray {
        require(maxOutput >= 0) { "maxOutput must be non-negative" }
        if (maxOutput == 0) return ByteArray(0)

        val result = ByteArrayOutputStream(minOf(maxOutput, 64 * 1024))
        try {
            XZInputStream(ByteArrayInputStream(input)).use { xz ->
                val buffer = ByteArray(32 * 1024)
                while (result.size() < maxOutput) {
                    val count = xz.read(buffer, 0, minOf(buffer.size, maxOutput - result.size()))
                    if (count < 0) break
                    if (count == 0) continue
                    result.write(buffer, 0, count)
                }
            }
        } catch (e: IOException) {
            if (!allowTruncated) throw e
            // Prefix mode is used only by diagnostic callers; keep bytes emitted
            // before a truncated stream while still propagating malformed data.
            if (!e.message.orEmpty().contains("Unexpected end", ignoreCase = true)
                && !e.message.orEmpty().contains("truncated", ignoreCase = true)
            ) throw e
        }
        return result.toByteArray()
    }
}
