package com.kpgc.timerroot.ota

import org.json.JSONObject
import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest

/** Minimal native client for the SukiSU Nova theme mirror protocol. */
object NovaThemeStoreClient {
    private const val TOKEN_HEADER = "X-Sukisu-Theme-Token"

    @JvmField val MIRRORS = arrayOf(
        "https://themes.neko.shirkneko.top:8443/",
        "https://themes.oddnexus.top/",
    )

    data class Theme(
        @JvmField val id: String,
        @JvmField val version: Int,
        @JvmField val name: String,
        @JvmField val author: String,
        @JvmField val description: String,
        @JvmField val license: String,
        @JvmField val tags: String,
        @JvmField val downloads: Long,
        @JvmField val size: Long,
        @JvmField val sha256: String,
        @JvmField val path: String,
        @JvmField val previewPath: String,
        @JvmField val r18: Boolean,
    )

    data class Session(
        @JvmField val baseUrl: String,
        @JvmField val storeToken: String,
        @JvmField val appContext: Context,
        @JvmField val fromSukiSuNova: Boolean = false,
        @JvmField val updatedNovaPreferencesXml: String? = null,
    )

    @JvmStatic
    fun orderedMirrors(context: Context): Array<String> {
        // Keep the two SukiSU Nova mirrors currently confirmed by the user in the fallback chain.
        // The former mainland branch skipped oddnexus and only tried two unreachable mirrors.
        val regional = arrayOf(MIRRORS[0], MIRRORS[1])
        val selected = context.applicationContext.getSharedPreferences("nova_theme_store_device", Context.MODE_PRIVATE)
            .getString("selected_base", null)?.let { runCatching { normalizeBase(it) }.getOrNull() }
        return if (selected != null && MIRRORS.contains(selected)) arrayOf(selected) + regional.filterNot { it == selected } else regional
    }

    /** Matches Nova's per-mirror source selection. */
    @JvmStatic
    fun setSelectedMirror(context: Context, baseUrl: String) {
        val base = normalizeBase(baseUrl)
        if (!MIRRORS.contains(base)) throw IOException("未知主题镜像")
        val prefs = context.applicationContext.getSharedPreferences("nova_theme_store_device", Context.MODE_PRIVATE)
        if (!prefs.edit().putString("selected_base", base).commit()) throw IOException("镜像选择保存失败")
    }

    /** A user-supplied mirror token takes precedence; blank restores the independent auto credential flow. */
    @JvmStatic
    fun setMirrorToken(context: Context, baseUrl: String, token: String) {
        val base = normalizeBase(baseUrl)
        if (!MIRRORS.contains(base)) throw IOException("未知主题镜像")
        if (token.trimStart().startsWith("{")) {
            importDeviceCredential(context, base, token)
            return
        }
        val prefs = context.applicationContext.getSharedPreferences("nova_theme_store_device", Context.MODE_PRIVATE)
        val editor = prefs.edit()
        if (token.isBlank()) editor.remove(tokenKey(base)) else editor.putString(tokenKey(base), token.trim())
        if (!editor.commit()) throw IOException("令牌设置保存失败")
    }

    /** Imports the JSON issued by /account/api/access without using SukiSU Nova. */
    @JvmStatic
    fun importDeviceCredential(context: Context, baseUrl: String, credentialJson: String) {
        val base = normalizeBase(baseUrl)
        if (!MIRRORS.contains(base)) throw IOException("未知主题镜像")
        val raw = try { JSONObject(credentialJson) } catch (e: Exception) {
            throw IOException("设备凭据 JSON 格式无效", e)
        }
        val access = raw.optString("accessToken").ifBlank { raw.optString("token") }
        val refresh = raw.optString("refreshToken")
        val expiresAt = raw.optLong("expiresAt")
        val refreshAfter = raw.optLong("refreshAfter", expiresAt - 120)
        val refreshExpiresAt = raw.optLong("refreshExpiresAt")
        val now = System.currentTimeMillis() / 1000
        if (!validAccessToken(access) || !validRefreshToken(refresh) ||
            expiresAt <= now || refreshAfter >= expiresAt || refreshExpiresAt <= now) {
            throw IOException("设备凭据已过期或字段不完整")
        }
        val credential = JSONObject().put("baseUrl", base)
            .put("owner", raw.optString("owner"))
            .put("credentialSource", "timerroot")
            .put("accessToken", access).put("refreshToken", refresh)
            .put("expiresAt", expiresAt).put("refreshAfter", refreshAfter)
            .put("refreshExpiresAt", refreshExpiresAt).put("revoked", false)
        val prefs = context.applicationContext.getSharedPreferences("nova_theme_store_device", Context.MODE_PRIVATE)
        if (!prefs.edit().remove(tokenKey(base)).putString(credentialKey(base), credential.toString()).commit()) {
            throw IOException("设备凭据保存失败")
        }
    }

    /** Matches Nova's reset action: clear only this app's local token; next use requests client/access again. */
    @JvmStatic
    fun resetDeviceAuthorization(context: Context, baseUrl: String) {
        val base = normalizeBase(baseUrl)
        val prefs = context.applicationContext.getSharedPreferences("nova_theme_store_device", Context.MODE_PRIVATE)
        if (!prefs.edit().remove(credentialKey(base)).remove(tokenKey(base)).commit()) {
            throw IOException("本机设备授权重置失败")
        }
    }

    /** Mirrors Nova's per-mirror access/refresh flow; TimerRoot owns its rotating credential. */
    @JvmStatic
    fun openGuestSession(
        baseUrl: String,
        context: Context,
        accountUserId: String?,
        accountBearerToken: String? = null,
    ): Session = synchronized(accessLock) {
        val base = normalizeBase(baseUrl)
        val now = System.currentTimeMillis() / 1000
        val prefs = context.applicationContext.getSharedPreferences("nova_theme_store_device", Context.MODE_PRIVATE)
        val configuredToken = prefs.getString(tokenKey(base), null)?.trim().orEmpty()
        if (configuredToken.isNotEmpty()) return@synchronized Session(base, configuredToken, context.applicationContext)

        val key = credentialKey(base)
        val savedText = prefs.getString(key, null)
        val saved = savedText?.let { runCatching { JSONObject(it) }.getOrNull()
            ?: throw IOException("本地主题商店设备凭据损坏") }
        val owner = accountUserId.orEmpty()
        val usable = saved?.takeIf {
            it.optString("credentialSource", "") == "timerroot" &&
                (it.optString("owner", "").isBlank() || it.optString("owner", "") == owner)
        }
        if (usable?.optBoolean("revoked", false) == true) {
            throw IOException("TimerRoot 设备授权已撤销或过期；重置此源授权后重新申请")
        }
        if (usable != null && usable.optLong("refreshExpiresAt") > now &&
            usable.optLong("refreshAfter", usable.optLong("expiresAt") - 120) > now + 15 &&
            validAccessToken(usable.optString("accessToken")) && validRefreshToken(usable.optString("refreshToken"))) {
            return@synchronized Session(base, usable.getString("accessToken"), context.applicationContext)
        }

        val rotating = usable != null
        val payload = if (rotating) JSONObject().put("refreshToken", usable!!.optString("refreshToken"))
            else JSONObject().put("name", "SukiSU Android")
        val result = try {
            requestJson(
                base + if (rotating) "client/refresh" else "client/access",
                "POST",
                payload.toString(),
                authorization = if (rotating) null else accountBearerToken?.takeIf { it.isNotBlank() }?.let { "Bearer $it" },
            )
        } catch (e: IOException) {
            if (rotating && (e.message?.contains("HTTP 401") == true || e.message?.contains("HTTP 403") == true)) {
                usable!!.put("revoked", true)
                if (!prefs.edit().putString(key, usable.toString()).commit()) {
                    throw IOException("设备授权已失效，且本地撤销状态保存失败", e)
                }
                throw IOException("TimerRoot 设备授权已撤销或过期；重置此源授权后重新申请", e)
            }
            throw e
        }
        val access = result.optString("accessToken")
        val refresh = result.optString("refreshToken")
        val expiresAt = result.optLong("expiresAt")
        val refreshAfter = result.optLong("refreshAfter", expiresAt - 120)
        val refreshExpiresAt = result.optLong("refreshExpiresAt")
        if (!result.optBoolean("ok", true) || !validAccessToken(access) || !validRefreshToken(refresh) ||
            expiresAt <= now || refreshAfter >= expiresAt || refreshExpiresAt <= now) {
            throw IOException(result.optString("error", "主题商店返回的设备凭据无效"))
        }
        val credential = JSONObject().put("baseUrl", base).put("owner", owner)
            .put("credentialSource", "timerroot")
            .put("accessToken", access).put("refreshToken", refresh).put("expiresAt", expiresAt)
            .put("refreshAfter", refreshAfter).put("refreshExpiresAt", refreshExpiresAt).put("revoked", false)
        if (!prefs.edit().putString(key, credential.toString()).commit()) throw IOException("设备凭据保存失败")
        Session(base, access, context.applicationContext)
    }

    private val accessLock = Any()

    private fun credentialKey(base: String): String = "device_" + MessageDigest.getInstance("SHA-256")
        .digest(base.toByteArray(Charsets.UTF_8)).take(12).joinToString("") { "%02x".format(it) }

    private fun tokenKey(base: String): String = "token_" + credentialKey(base)

    private fun validAccessToken(value: String) = value.matches(Regex("sa_[a-f0-9]{64}"))
    private fun validRefreshToken(value: String) = value.matches(Regex("sr_[a-f0-9]{64}"))

    private fun readLimitedText(input: java.io.InputStream, maxBytes: Int): String {
        val out = ByteArrayOutputStream()
        val buffer = ByteArray(8192)
        while (true) {
            val count = input.read(buffer)
            if (count < 0) break
            if (out.size() + count > maxBytes) throw IOException("主题目录超过 2 MB")
            out.write(buffer, 0, count)
        }
        return out.toString(Charsets.UTF_8.name())
    }

    @JvmStatic
    fun listThemes(session: Session): Array<Theme> {
        val prefs = session.appContext.getSharedPreferences("nova_theme_store_device", Context.MODE_PRIVATE)
        val catalogKey = "catalog_" + credentialKey(session.baseUrl)
        val cached = prefs.getString(catalogKey, null)
        val etag = prefs.getString(catalogKey + "_etag", null)
        val connection = open(session.baseUrl + "catalog.json")
        val root = try {
            connection.requestMethod = "GET"
            connection.setRequestProperty("Accept", "application/json")
            connection.setRequestProperty("X-Requested-With", "SukiSUThemeAdmin")
            connection.setRequestProperty("Cache-Control", "no-cache")
            connection.setRequestProperty(TOKEN_HEADER, session.storeToken)
            if (!etag.isNullOrBlank()) connection.setRequestProperty("If-None-Match", etag)
            val code = connection.responseCode
            if (code == HttpURLConnection.HTTP_NOT_MODIFIED) {
                JSONObject(cached ?: throw IOException("主题目录返回 304，但本地没有缓存"))
            } else {
                val stream = if (code in 200..299) connection.inputStream else connection.errorStream
                val text = stream?.use { readLimitedText(it, 2 * 1024 * 1024) }.orEmpty()
                if (code !in 200..299) {
                    if (code == HttpURLConnection.HTTP_UNAUTHORIZED || code == HttpURLConnection.HTTP_FORBIDDEN) {
                        throw IOException("HTTP $code for catalog")
                    }
                    val message = runCatching { JSONObject(text).optString("error") }.getOrNull()
                    throw IOException(message?.takeIf { it.isNotBlank() } ?: "主题目录 HTTP $code")
                }
                val parsed = JSONObject(text)
                if (parsed.optInt("schema", 1) > 1) throw IOException("主题目录版本暂不支持")
                prefs.edit().putString(catalogKey, text).putString(catalogKey + "_etag", connection.getHeaderField("ETag")).apply()
                parsed
            }
        } catch (e: IOException) {
            if (e.message?.contains("HTTP 401") == true || e.message?.contains("HTTP 403") == true) throw e
            cached?.let { JSONObject(it) } ?: throw e
        } finally {
            connection.disconnect()
        }
        if (root.optBoolean("maintenance")) throw IOException("主题商店正在维护")
        val items = root.optJSONArray("themes") ?: throw IOException("主题商店目录格式无效")
        return Array(items.length()) { i ->
            val item = items.getJSONObject(i)
            Theme(
                id = item.optString("id"),
                version = item.optInt("version", 1),
                name = item.optString("name", "未命名主题"),
                author = item.optString("author", "未知作者"),
                description = item.optString("description"),
                license = item.optString("license"),
                tags = item.optJSONArray("tags")?.let { tags ->
                    (0 until tags.length()).map { tags.optString(it) }
                        .filterNot { it.trim().equals("r18", ignoreCase = true) }
                        .joinToString(" · ")
                }.orEmpty(),
                downloads = item.optLong("downloads"),
                size = item.optLong("size"),
                sha256 = item.optString("sha256"),
                path = item.optString("path"),
                previewPath = item.optString("previewPath"),
                r18 = item.optBoolean("r18"),
            )
        }
    }

    @JvmStatic
    fun loadPreview(session: Session, path: String): ByteArray? = loadAsset(session, path, 8L * 1024 * 1024)

    @JvmStatic
    fun downloadTheme(session: Session, theme: Theme, output: File): File {
        if (theme.id.isBlank() || theme.path.isBlank() || theme.path.contains("..") ||
            theme.path.startsWith("http://") || theme.path.startsWith("https://") ||
            theme.size !in 1..256L * 1024 * 1024) {
            throw IOException("主题目录字段校验失败")
        }
        val path = theme.path.removePrefix("/")
        val connection = openAsset(session, path)
        try {
            val status = connection.responseCode
            val declaredLength = connection.getHeaderFieldLong("Content-Length", -1L)
            val contentType = connection.contentType.orEmpty()
            if (status !in 200..299) {
                val detail = (connection.errorStream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }
                    .orEmpty()).take(240).replace(Regex("\\s+"), " ")
                throw IOException("主题源下载失败：HTTP $status，Content-Type=${contentType.ifBlank { "unknown" }}" +
                    if (detail.isBlank()) "" else "，$detail")
            }
            var total = 0L
            output.parentFile?.mkdirs()
            output.outputStream().buffered().use { out ->
                connection.inputStream.use { input ->
                    val buffer = ByteArray(64 * 1024)
                    while (true) {
                        val count = input.read(buffer)
                        if (count < 0) break
                        total += count
                        if (total > 256L * 1024 * 1024) {
                            throw IOException("主题包超过 256 MB 下载上限")
                        }
                        out.write(buffer, 0, count)
                    }
                }
            }
            if (total < 16L) {
                output.delete()
                throw IOException("主题包响应不完整：仅收到 $total 字节，HTTP $status，Content-Length=$declaredLength，Content-Type=${contentType.ifBlank { "unknown" }}")
            }
            val magic = ByteArray(4)
            output.inputStream().use { input ->
                if (input.read(magic) != magic.size || !magic.contentEquals(byteArrayOf(0x53, 0x4b, 0x54, 0x48))) {
                    output.delete()
                    throw IOException("主题源返回内容不是 SukiSU Nova .sukisu 包（SKTH 头缺失；HTTP $status，Content-Type=${contentType.ifBlank { "unknown" }}）")
                }
            }
            return output
        } finally {
            connection.disconnect()
        }
    }

    private fun loadAsset(session: Session, path: String, maxBytes: Long): ByteArray? {
        if (path.isBlank() || path.contains("..") || path.startsWith("http://") || path.startsWith("https://")) return null
        val connection = openAsset(session, path.removePrefix("/"))
        try {
            val out = ByteArrayOutputStream()
            connection.inputStream.use { input ->
                val buffer = ByteArray(8192)
                while (true) {
                    val count = input.read(buffer)
                    if (count < 0) break
                    if (out.size().toLong() + count > maxBytes) throw IOException("主题预览图过大")
                    out.write(buffer, 0, count)
                }
            }
            return out.toByteArray()
        } catch (_: Exception) {
            return null
        } finally {
            connection.disconnect()
        }
    }

    private fun openAsset(session: Session, path: String): HttpURLConnection {
        var target = URL(session.baseUrl + path)
        var sendToken = true
        repeat(6) { hop ->
            val connection = open(target.toString())
            if (sendToken) connection.setRequestProperty(TOKEN_HEADER, session.storeToken)
            val status = connection.responseCode
            if (status !in setOf(301, 302, 303, 307, 308)) return connection
            val location = connection.getHeaderField("Location")
            connection.disconnect()
            if (location.isNullOrBlank()) throw IOException("主题源重定向缺少 Location")
            if (hop >= 5) throw IOException("主题源重定向次数超过 5 次")
            val next = URL(target, location)
            if (!next.protocol.equals("https", ignoreCase = true) || next.userInfo != null ||
                next.host.isNullOrBlank()) {
                throw IOException("主题源重定向目标无效或不是 HTTPS")
            }
            sendToken = target.protocol.equals(next.protocol, true) &&
                target.host.equals(next.host, true) && target.port == next.port
            target = next
        }
        throw IOException("主题源重定向处理失败")
    }

    private fun requestJson(
        url: String,
        method: String,
        body: String?,
        bearer: String? = null,
        authorization: String? = null,
    ): JSONObject {
        val connection = open(url)
        try {
            connection.requestMethod = method
            connection.setRequestProperty("Accept", "application/json")
            connection.setRequestProperty("X-Requested-With", "SukiSUThemeAdmin")
            connection.setRequestProperty("Cache-Control", "no-store")
            if (body != null) {
                connection.doOutput = true
                connection.setRequestProperty("Content-Type", "application/json; charset=utf-8")
            }
            if (bearer != null) connection.setRequestProperty(TOKEN_HEADER, bearer)
            if (authorization != null) connection.setRequestProperty("Authorization", authorization)
            if (body != null) connection.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
            val code = connection.responseCode
            val stream = if (code in 200..299) connection.inputStream else connection.errorStream
            val text = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }.orEmpty()
            if (code !in 200..299) {
                val detail = runCatching { JSONObject(text).optString("error") }.getOrNull()
                val reason = detail?.takeIf { it.isNotBlank() } ?: "主题商店请求失败"
                throw IOException("$reason (HTTP $code)")
            }
            return JSONObject(text)
        } finally {
            connection.disconnect()
        }
    }

    @JvmStatic
    fun loginAccount(context: Context, baseUrl: String, login: String, password: String): JSONObject {
        val base = normalizeBase(baseUrl)
        return accountRequest(context, base, "auth/login", "POST", JSONObject()
            .put("login", login).put("password", password).toString())
    }

    @JvmStatic
    fun listAccountDevices(context: Context, baseUrl: String): JSONObject {
        val base = normalizeBase(baseUrl)
        return accountRequest(context, base, "access", "GET", null)
    }

    @JvmStatic
    fun issueAccountDevice(context: Context, baseUrl: String, name: String, expiresDays: Int): JSONObject {
        val base = normalizeBase(baseUrl)
        return accountRequest(context, base, "access", "POST", JSONObject()
            .put("name", name).put("expiresDays", expiresDays).toString())
    }

    @JvmStatic
    fun revokeAccountDevice(context: Context, baseUrl: String, id: String): JSONObject {
        val base = normalizeBase(baseUrl)
        return accountRequest(context, base, "access/revoke", "POST", JSONObject().put("id", id).toString())
    }

    private fun accountRequest(context: Context, base: String, path: String, method: String, body: String?): JSONObject {
        val prefs = context.applicationContext.getSharedPreferences("nova_theme_store_account", Context.MODE_PRIVATE)
        val connection = open(base + "account/api/" + path)
        try {
            connection.requestMethod = method
            connection.setRequestProperty("Accept", "application/json")
            connection.setRequestProperty("X-Requested-With", "SukiSUThemeAdmin")
            connection.setRequestProperty("Cache-Control", "no-store")
            prefs.getString(accountCookieKey(base), null)?.takeIf { it.isNotBlank() }?.let {
                connection.setRequestProperty("Cookie", it)
            }
            if (body != null) {
                connection.doOutput = true
                connection.setRequestProperty("Content-Type", "application/json; charset=utf-8")
                connection.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
            }
            val code = connection.responseCode
            val setCookies = connection.headerFields["Set-Cookie"].orEmpty()
                .mapNotNull { it.substringBefore(';').trim().takeIf(String::isNotBlank) }
            if (setCookies.isNotEmpty()) {
                prefs.edit().putString(accountCookieKey(base), setCookies.joinToString("; ")).commit()
            }
            val stream = if (code in 200..299) connection.inputStream else connection.errorStream
            val text = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }.orEmpty()
            val result = runCatching { JSONObject(text) }.getOrElse { JSONObject() }
            if (code !in 200..299 || result.optBoolean("ok", false).not()) {
                val detail = result.optString("error").takeIf { it.isNotBlank() } ?: "账号接口请求失败"
                throw IOException("$detail (HTTP $code)")
            }
            return result
        } finally {
            connection.disconnect()
        }
    }

    private fun accountCookieKey(base: String): String = "cookie_" + MessageDigest.getInstance("SHA-256")
        .digest(base.toByteArray(Charsets.UTF_8)).take(12).joinToString("") { "%02x".format(it) }

    private fun open(url: String): HttpURLConnection {
        if (!url.startsWith("https://")) throw IOException("主题商店仅允许 HTTPS")
        return (URL(url).openConnection() as HttpURLConnection).apply {
            connectTimeout = 10000
            readTimeout = 20000
            instanceFollowRedirects = false
            setRequestProperty("User-Agent", "TimerRoot/1.0.0 (Android)")
        }
    }

    private fun normalizeBase(value: String): String {
        if (!value.startsWith("https://") || value.contains("@") || value.contains("?") || value.contains("#")) {
            throw IOException("主题商店地址无效")
        }
        return value.trimEnd('/') + "/"
    }
}
