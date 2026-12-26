package com.kpgc.timerroot.ota

import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.nio.charset.StandardCharsets
import java.util.Locale
import java.util.concurrent.atomic.AtomicLong
import java.util.function.Consumer
import java.util.zip.GZIPInputStream
import kotlin.math.min

/** Incrementally extracts only boot.img from a remote gzip-compressed tar ROM. */
object TgzBootExtractor {
    private const val TAR_BLOCK = 512
    private const val RANGE_CHUNK = 4 * 1024 * 1024
    private const val MAX_BOOT_BYTES = 512L * 1024 * 1024

    fun extract(
        reader: HttpRangeReader,
        url: String,
        archiveLength: Long,
        output: File,
        log: Consumer<String>
    ): Long {
        val downloaded = AtomicLong(0L)
        val lastProgress = AtomicLong(0L)
        val progressLock = Any()
        fun reportProgress(bytes: Int) {
            downloaded.addAndGet(bytes.toLong())
            val now = System.nanoTime() / 1_000_000L
            synchronized(progressLock) {
                if (now - lastProgress.get() >= 1000L) {
                    lastProgress.set(now)
                    log.accept("[ota-progress-tgz] ${downloaded.get()}/$archiveLength")
                }
            }
        }

        if (output.exists() && !output.delete()) {
            throw IOException("删不掉旧文件 ${output.absolutePath}")
        }
        val source = HttpRangeInputStream(reader, url, archiveLength, RANGE_CHUNK, ::reportProgress)
        try {
            GZIPInputStream(source, 32 * 1024).use { gzip ->
                val imageBytes = extractTarBoot(gzip, output)
                log.accept("gzip/tar ROM 中已定位 boot.img：${formatSize(imageBytes)}")
                return imageBytes
            }
        } catch (e: Throwable) {
            output.delete()
            throw e
        }
    }

    private fun extractTarBoot(input: InputStream, output: File): Long {
        var longName: String? = null
        var paxPath: String? = null
        var entries = 0
        var sawVendorBoot = false
        while (true) {
            val header = ByteArray(TAR_BLOCK)
            if (!readBlock(input, header)) {
                throw IOException("gzip/tar 包提前结束，未找到 images/boot.img")
            }
            if (header.all { it == 0.toByte() }) {
                val detail = if (sawVendorBoot) "；发现 vendor_boot.img，但没有 boot.img" else ""
                throw IOException("tar 目录结束，未找到 boot.img$detail")
            }
            entries++
            if (entries > 200_000) throw IOException("tar 目录项过多，拒绝继续扫描")

            val rawName = tarString(header, 0, 100)
            val prefix = tarString(header, 345, 155)
            val headerName = if (prefix.isEmpty()) rawName else "$prefix/$rawName"
            val size = tarNumber(header, 124, 12)
            if (size < 0) throw IOException("tar 文件长度字段无效：$headerName")
            val type = header[156].toInt().toChar()
            val name = paxPath ?: longName ?: headerName
            paxPath = null
            longName = null

            when (type) {
                'L' -> {
                    if (size > 64 * 1024) throw IOException("tar GNU 长文件名过长")
                    longName = readEntryText(input, size)
                    skipPadding(input, size)
                    continue
                }
                'x', 'g' -> {
                    if (size > 1024 * 1024) throw IOException("tar PAX 扩展头过大")
                    val pax = readEntryText(input, size)
                    paxPath = paxValue(pax, "path") ?: paxPath
                    skipPadding(input, size)
                    continue
                }
            }

            val baseName = name.substringAfterLast('/').lowercase(Locale.ROOT)
            val regularFile = type == '\u0000' || type == '0' || type == '7'
            if (regularFile && (baseName == "trz" || baseName.endsWith(".trz"))) {
                throw IOException(
                    "检测到 TGZ 内嵌 TRZ 格式，暂不支持直接导入；请先用其他方式提取 boot.img，再选择本地 boot.img 导入"
                )
            }
            if (regularFile && baseName == "vendor_boot.img") sawVendorBoot = true
            if (regularFile && baseName == "boot.img") {
                if (size <= 0 || size > MAX_BOOT_BYTES) {
                    throw IOException("tar 中 boot.img 长度异常：${formatSize(size)}")
                }
                output.parentFile?.mkdirs()
                FileOutputStream(output).use { out -> copyExactly(input, out, size) }
                if (output.length() != size) throw IOException("boot.img 提取长度不完整")
                return size
            }
            skipExactly(input, size)
            skipPadding(input, size)
        }
    }

    private fun readBlock(input: InputStream, block: ByteArray): Boolean {
        var offset = 0
        while (offset < block.size) {
            val count = input.read(block, offset, block.size - offset)
            if (count < 0) {
                if (offset == 0) return false
                throw IOException("tar header 不完整")
            }
            if (count == 0) continue
            offset += count
        }
        return true
    }

    private fun readEntryText(input: InputStream, size: Long): String {
        val bytes = ByteArrayOutputStream(size.toInt())
        copyExactly(input, bytes, size)
        return String(bytes.toByteArray(), StandardCharsets.UTF_8).trimEnd('\u0000', '\n')
    }

    private fun paxValue(text: String, key: String): String? {
        var offset = 0
        while (offset < text.length) {
            val space = text.indexOf(' ', offset)
            if (space < 0) break
            val recordLength = text.substring(offset, space).toIntOrNull() ?: break
            if (recordLength <= 0 || offset + recordLength > text.length) break
            val record = text.substring(space + 1, offset + recordLength).trimEnd('\n', '\u0000')
            val prefix = "$key="
            if (record.startsWith(prefix)) return record.substring(prefix.length)
            offset += recordLength
        }
        return null
    }

    private fun tarString(header: ByteArray, offset: Int, length: Int): String {
        var end = offset
        while (end < offset + length && header[end] != 0.toByte()) end++
        return String(header, offset, end - offset, StandardCharsets.UTF_8)
    }

    private fun tarNumber(header: ByteArray, offset: Int, length: Int): Long {
        if (header[offset].toInt() and 0x80 != 0) {
            var value = (header[offset].toInt() and 0x7f).toLong()
            for (i in offset + 1 until offset + length) {
                if (value > (Long.MAX_VALUE ushr 8)) return -1
                value = (value shl 8) or (header[i].toInt() and 0xff).toLong()
            }
            return value
        }
        var value = 0L
        var started = false
        for (i in offset until offset + length) {
            val c = header[i].toInt() and 0xff
            if (c == 0 || c == 32) {
                if (started) break
                continue
            }
            if (c !in '0'.code..'7'.code) return -1
            started = true
            if (value > (Long.MAX_VALUE - 7) / 8) return -1
            value = value * 8 + (c - '0'.code)
        }
        return value
    }

    private fun copyExactly(input: InputStream, output: java.io.OutputStream, size: Long) {
        val buffer = ByteArray(64 * 1024)
        var remaining = size
        while (remaining > 0) {
            val count = input.read(buffer, 0, min(buffer.size.toLong(), remaining).toInt())
            if (count < 0) throw IOException("tar 中 boot.img 数据被截断")
            if (count == 0) continue
            output.write(buffer, 0, count)
            remaining -= count
        }
    }

    private fun skipExactly(input: InputStream, size: Long) {
        var remaining = size
        val buffer = ByteArray(64 * 1024)
        while (remaining > 0) {
            val skipped = input.skip(remaining)
            if (skipped > 0) {
                remaining -= skipped
            } else {
                val count = input.read(buffer, 0, min(buffer.size.toLong(), remaining).toInt())
                if (count < 0) throw IOException("tar 数据区被截断")
                remaining -= count.toLong()
            }
        }
    }

    private fun skipPadding(input: InputStream, size: Long) {
        val padding = (TAR_BLOCK - size % TAR_BLOCK) % TAR_BLOCK
        skipExactly(input, padding)
    }

    private fun formatSize(bytes: Long): String = when {
        bytes < 1024 -> "$bytes B"
        bytes < 1024L * 1024 -> String.format(Locale.US, "%.0f KB", bytes / 1024.0)
        else -> String.format(Locale.US, "%.1f MB", bytes / (1024.0 * 1024.0))
    }

    private class HttpRangeInputStream(
        private val reader: HttpRangeReader,
        private val url: String,
        private val length: Long,
        private val chunkSize: Int,
        private val onBytes: (Int) -> Unit
    ) : InputStream() {
        private var nextOffset = 0L
        private var buffer = ByteArray(0)
        private var bufferOffset = 0

        override fun read(): Int {
            if (!ensureData()) return -1
            return buffer[bufferOffset++].toInt() and 0xff
        }

        override fun read(bytes: ByteArray, offset: Int, count: Int): Int {
            if (offset < 0 || count < 0 || count > bytes.size - offset) {
                throw IndexOutOfBoundsException()
            }
            if (count == 0) return 0
            if (!ensureData()) return -1
            val available = buffer.size - bufferOffset
            val copied = min(count, available)
            buffer.copyInto(bytes, offset, bufferOffset, bufferOffset + copied)
            bufferOffset += copied
            return copied
        }

        private fun ensureData(): Boolean {
            if (bufferOffset < buffer.size) return true
            if (nextOffset >= length) return false
            val count = min(chunkSize.toLong(), length - nextOffset).toInt()
            buffer = reader.readWithProgress(url, nextOffset, count, onBytes)
                ?: throw IOException("TGZ Range 读取失败，偏移=$nextOffset 长度=$count")
            nextOffset += count
            bufferOffset = 0
            return buffer.isNotEmpty()
        }
    }
}
