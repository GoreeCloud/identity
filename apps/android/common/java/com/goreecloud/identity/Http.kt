// SPDX-License-Identifier: Apache-2.0
package com.goreecloud.identity

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URI
import java.nio.ByteBuffer
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject
import org.json.JSONTokener

// Adapted from the Android app of GoreeCloud Drive (Apache-2.0).

/**
 * What can go wrong, in one word: "network" may be tried again, "session" needs a new sign-in, "again" needs a
 * fresh proof of who is asking, "last" would leave no way in, "gone" is not there, "refused" and "invalid" explain themselves.
 */
internal class Trouble(val code: String, message: String, cause: Throwable? = null) : Exception(message, cause)
internal fun fail(code: String, message: String, cause: Throwable? = null): Nothing = throw Trouble(code, message, cause)

private const val MOST = 4 * 1024 * 1024

internal class Ask(val method: String, val url: URI, val headers: Map<String, String> = emptyMap(), val body: ByteArray? = null)
internal class Answer(val status: Int, val type: String?, val body: ByteArray = byteArrayOf(), val cookies: List<String> = emptyList(), val location: String? = null)
/** One request. IOException stands for "no complete answer". */
internal fun interface Http { @Throws(IOException::class) fun send(ask: Ask): Answer }

/** The platform decides which certificates are trusted. No redirects and no cache. */
internal class PhoneHttp : Http {
    override fun send(ask: Ask): Answer {
        if (ask.url.scheme != "https") fail("invalid", "Only HTTPS is supported.")
        val line = ask.url.toURL().openConnection() as HttpURLConnection
        try {
            line.requestMethod = ask.method
            line.instanceFollowRedirects = false
            line.useCaches = false
            line.connectTimeout = 15_000
            line.readTimeout = 30_000
            line.setRequestProperty("Cache-Control", "no-store")
            ask.headers.forEach { (name, value) -> line.setRequestProperty(name, value) }
            if (ask.body != null) {
                line.doOutput = true
                line.setFixedLengthStreamingMode(ask.body.size)
                line.outputStream.use { it.write(ask.body) }
            }
            val status = line.responseCode
            val out = ByteArrayOutputStream()
            (if (status < 400) line.inputStream else line.errorStream)?.use { input ->
                val buffer = ByteArray(16 * 1024)
                while (true) {
                    val n = input.read(buffer)
                    if (n < 0) break
                    if (out.size() + n > MOST) fail("invalid", "The answer of the server is too large.")
                    out.write(buffer, 0, n)
                }
            }
            return Answer(status, line.contentType, out.toByteArray(), line.headerFields.filterKeys { it.equals("Set-Cookie", true) }.values.flatten(), line.getHeaderField("Location"))
        } finally { line.disconnect() }
    }
}

/** The https address of a server, without a path. People may leave out "https://". */
internal fun serverOrigin(input: String): URI {
    val wrong = { fail("invalid", "Enter the address of your GoreeCloud, for example identity.example.org.") }
    val text = input.trim().trimEnd('/').let { if ("://" in it) it else "https://$it" }
    val uri = try { URI(text) } catch (_: Exception) { wrong() }
    val host = uri.host
    if (text.length > 2048 || !text.all { it.code in 33..126 } || uri.scheme != "https" || host.isNullOrBlank() || host.endsWith(".") || '.' !in host ||
        uri.rawUserInfo != null || uri.rawQuery != null || uri.rawFragment != null || !uri.rawPath.isNullOrEmpty() ||
        uri.rawAuthority.endsWith(":") || uri.port == 0 || uri.port > 65535) wrong()
    return URI("https://" + host.lowercase(java.util.Locale.ROOT) + if (uri.port > 0 && uri.port != 443) ":${uri.port}" else "")
}

// The platform's parser is recursive and accepts more than JSON. The nesting is limited
// first, and extensions which would defeat this check are refused.
private fun checkStructure(text: String) {
    val stack = ArrayDeque<Char>()
    var quoted = false
    var escaped = false
    for (c in text) {
        if (quoted) {
            if (c.code < 32) fail("invalid", "Invalid answer.")
            if (escaped) escaped = false else if (c == '\\') escaped = true else if (c == '"') quoted = false
        } else when (c) {
            '"' -> quoted = true
            '\u0000', '\'', '/', '#', ';', '=' -> fail("invalid", "Invalid answer.")
            '{', '[' -> { if (stack.size >= 32) fail("invalid", "Invalid answer."); stack.addLast(c) }
            '}', ']' -> if (stack.removeLastOrNull() != if (c == '}') '{' else '[') fail("invalid", "Invalid answer.")
        }
    }
    if (quoted || stack.isNotEmpty()) fail("invalid", "Invalid answer.")
}
internal fun parseObject(text: String): JSONObject {
    checkStructure(text)
    try {
        val reader = JSONTokener(text)
        val value = reader.nextValue()
        if (reader.nextClean() != '\u0000' || value !is JSONObject) fail("invalid", "Invalid answer.")
        return value
    } catch (_: JSONException) {
        // A parser message can include the original passkey response.
        fail("invalid", "Invalid answer.")
    }
}
/** A web server in between answers with a page when Identity does not. That is no answer. */
internal fun parse(answer: Answer): JSONObject {
    if (answer.type?.substringBefore(';')?.trim()?.equals("application/json", true) != true) fail("network", "Your GoreeCloud does not answer right now.")
    return try { parseObject(Charsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(answer.body)).toString()) }
    catch (e: Exception) { fail("invalid", "Your GoreeCloud did not answer as expected.", e) }
}
internal fun JSONObject.text(name: String): String? = opt(name) as? String
internal fun JSONObject.child(name: String): JSONObject? = opt(name) as? JSONObject
internal fun JSONObject.whole(name: String): Long? = when (val n = opt(name)) { is Int -> n.toLong(); is Long -> n; else -> null }
internal fun JSONObject.yes(name: String): Boolean = opt(name) == true
internal fun JSONObject.each(name: String): List<JSONObject> = (opt(name) as? JSONArray)?.let { a -> List(a.length()) { a.opt(it) as? JSONObject }.filterNotNull() }.orEmpty()
internal fun JSONObject.words(name: String): List<String> = (opt(name) as? JSONArray)?.let { a -> List(a.length()) { a.opt(it) as? String }.filterNotNull() }.orEmpty()

/** Text from the server or from another device cannot turn the page's own words around. */
internal fun clean(value: String?, most: Int = 100): String = value.orEmpty()
    .filterNot { it.code < 32 || it.code == 127 || it.code in 0x202a..0x202e || it.code in 0x2066..0x2069 }.trim().take(most)
