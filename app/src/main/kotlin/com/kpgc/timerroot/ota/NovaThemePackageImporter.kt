package com.kpgc.timerroot.ota

import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.util.zip.ZipInputStream
import javax.crypto.Cipher
import javax.crypto.CipherInputStream
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/** Reads SukiSU Nova .sukisu packages; format/key follow the upstream ThemePackageCrypto. */
object NovaThemePackageImporter {
    data class ImportedTheme(
        @JvmField val title: String,
        @JvmField val keyColor: Int,
        @JvmField val backgroundPath: String?,
        @JvmField val cardBackgroundPath: String?,
        @JvmField val settingsJson: String,
    )

    private val magic = byteArrayOf(0x53, 0x4b, 0x54, 0x48)
    private val key = byteArrayOf(
        0x41, 0xdc.toByte(), 0x17, 0x4e, 0x50, 0x96.toByte(), 0xb4.toByte(), 0xee.toByte(),
        0x93.toByte(), 0x31, 0x1c, 0xc8.toByte(), 0x92.toByte(), 0xb1.toByte(), 0x32, 0xe2.toByte(),
        0x19, 0x61, 0x01, 0x2b, 0x14, 0xcf.toByte(), 0x21, 0x79, 0x54, 0x0f, 0x20, 0x3c,
        0xa7.toByte(), 0x2a, 0xb9.toByte(), 0xc1.toByte()
    )

    @JvmStatic
    fun importPackage(input: InputStream, outputDir: File): ImportedTheme {
        val header = ByteArray(16)
        var offset = 0
        while (offset < header.size) {
            val count = input.read(header, offset, header.size - offset)
            if (count < 0) throw IllegalArgumentException("SukiSU Nova 主题包头不完整")
            offset += count
        }
        if (!magic.indices.all { header[it] == magic[it] }) {
            throw IllegalArgumentException("文件不是 SukiSU Nova .sukisu 主题包")
        }
        val iv = header.copyOfRange(4, 16)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
        outputDir.mkdirs()
        var themeJson: JSONObject? = null
        var background: File? = null
        var cardBackground: File? = null
        CipherInputStream(input, cipher).use { decrypted ->
            ZipInputStream(decrypted).use { zip ->
                var entry = zip.nextEntry
                var total = 0L
                while (entry != null) {
                    if (entry.isDirectory) {
                        zip.closeEntry()
                        entry = zip.nextEntry
                        continue
                    }
                    val name = entry.name
                    if (name.contains("..") || name.startsWith('/') || name.startsWith('\\')) {
                        throw IllegalArgumentException("主题包包含无效路径")
                    }
                    when (name) {
                        "theme.json" -> {
                            val bytes = readLimited(zip, 1024 * 1024)
                            total += bytes.size
                            themeJson = JSONObject(String(bytes, Charsets.UTF_8))
                        }
                        "background", "background_dark", "background_light" -> {
                            val destination = File(outputDir, "nova-theme-background.img")
                            copyLimited(zip, destination, 64L * 1024 * 1024)
                            total += destination.length()
                            if (name == "background_dark" || background == null) background = destination
                        }
                        "card_background", "card_background_dark", "card_background_light" -> {
                            val destination = File(outputDir, "nova-theme-card-background.img")
                            copyLimited(zip, destination, 64L * 1024 * 1024)
                            total += destination.length()
                            if (name == "card_background_dark" || cardBackground == null) cardBackground = destination
                        }
                        else -> total += drain(zip, 130L * 1024 * 1024 - total)
                    }
                    if (total > 130L * 1024 * 1024) throw IllegalArgumentException("主题包解压内容超过限制")
                    zip.closeEntry()
                    entry = zip.nextEntry
                }
            }
        }
        val json = themeJson ?: throw IllegalArgumentException("主题包缺少 theme.json")
        val title = json.optString("customHomeTitle", "SukiSU Nova 主题").take(80)
        val keyColor = json.optInt("keyColor", 0xFF3DBDAF.toInt())
        return ImportedTheme(
            title = title,
            keyColor = keyColor,
            backgroundPath = background?.absolutePath,
            cardBackgroundPath = cardBackground?.absolutePath,
            settingsJson = json.toString(),
        )
    }

    private fun readLimited(input: InputStream, limit: Int): ByteArray {
        val out = ByteArrayOutputStream()
        val buffer = ByteArray(8192)
        while (true) {
            val count = input.read(buffer)
            if (count < 0) break
            if (out.size() + count > limit) throw IllegalArgumentException("主题配置 JSON 超过限制")
            out.write(buffer, 0, count)
        }
        return out.toByteArray()
    }

    private fun copyLimited(input: InputStream, output: File, limit: Long) {
        var total = 0L
        output.outputStream().buffered().use { out ->
            val buffer = ByteArray(64 * 1024)
            while (true) {
                val count = input.read(buffer)
                if (count < 0) break
                total += count
                if (total > limit) throw IllegalArgumentException("主题背景图片超过 64 MB")
                out.write(buffer, 0, count)
            }
        }
    }

    private fun drain(input: InputStream, limit: Long): Long {
        val buffer = ByteArray(8192)
        var total = 0L
        while (true) {
            val count = input.read(buffer)
            if (count < 0) return total
            total += count
            if (total > limit) throw IllegalArgumentException("主题包解压内容超过 130 MB")
        }
    }
}
