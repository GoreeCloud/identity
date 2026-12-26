// SPDX-License-Identifier: Apache-2.0
package com.goreecloud.identity

import java.io.IOException
import java.net.URI
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale
import org.json.JSONObject

// The account as My account's own interface describes it, and the words for it.

internal data class Passkey(val id: String, val name: String, val added: Long)
internal data class Place(val id: String, val title: String, val apps: List<String>, val used: Long, val here: Boolean)
internal data class Own(val title: String, val about: String, val icon: String, val url: String?)
internal data class Me(val username: String, val first: String, val name: String, val email: String, val contact: String, val passkeys: List<Passkey>,
    val password: Long, val codes: Int, val allCodes: Int, val places: List<Place>, val apps: List<Own>,
    /** Whether this GoreeCloud keeps photos, and since when this person has one. 0: none. */
    val photos: Boolean = false, val photo: Long = 0) {
    val hello: String get() = first.ifEmpty { username }
    /** The five lines of the print: the password, the passkey twice, codes, enough codes. The same as on the web. */
    val lines: List<Boolean> get() = listOf(password > 0, passkeys.isNotEmpty(), passkeys.isNotEmpty(), codes > 0, codes > 3)
    val complete: Boolean get() = lines.all { it }
}
internal data class Change(val id: String, val at: Long, val kind: String, val by: String, val who: String, val about: String, val before: String, val after: String,
    val device: String, val newDevice: Boolean, val mine: String, val asks: Boolean)
/** What was seen last, and when. changes is null where nobody keeps a record. */
internal data class Seen(val at: Long, val me: Me, val changes: List<Change>?) {
    val open: List<Change> get() = changes.orEmpty().filter { it.asks }
}

internal fun readMe(o: JSONObject): Me {
    val ways = o.child("ways") ?: fail("invalid", "Your GoreeCloud did not answer as expected.")
    return Me(clean(o.text("username")), clean(o.text("first")), clean(o.text("name")), clean(o.text("email"), 254), clean(o.text("contact"), 254),
        ways.each("passkeys").map { Passkey(it.text("id").orEmpty(), clean(it.text("name")).ifEmpty { "Passkey" }, it.whole("added") ?: 0) },
        ways.whole("password") ?: 0, (ways.whole("codes") ?: 0).toInt(), (o.whole("allCodes") ?: 12).toInt().coerceIn(1, 100),
        o.each("sessions").map { Place(it.text("id").orEmpty(), clean(it.text("title")), it.words("apps").map(::clean), it.whole("used") ?: 0, it.yes("here")) },
        o.each("apps").map { a -> Own(clean(a.text("title")), clean(a.text("about")), clean(a.text("icon")), a.text("url")?.takeIf { it.startsWith("https://") }) },
        o.yes("photos"), o.whole("photo") ?: 0)
}
internal fun readChanges(o: JSONObject): List<Change> = o.each("changes").map {
    Change(it.text("id").orEmpty(), it.whole("at") ?: 0, it.text("kind").orEmpty(), it.text("by").orEmpty(), clean(it.text("who")), clean(it.text("about")),
        clean(it.text("before"), 254), clean(it.text("after"), 254), clean(it.text("device")), it.yes("newDevice"), it.text("mine").orEmpty(), it.yes("asks"))
}

/** Talks to My account's interface as this person. Nothing here can reach another account. */
internal class Door(private val http: Http, private val tokens: Tokens, private val now: () -> Long = System::currentTimeMillis) {
    private fun ask(action: String, id: String? = null, body: JSONObject? = id?.let { JSONObject().put("id", it) }): JSONObject? =
        send(action, body?.toString()?.toByteArray(), "application/json").let { if (it.status == 204) null else parse(it) }
    private fun send(action: String, body: ByteArray?, type: String): Answer {
        for (attempt in 0..1) {
            val token = tokens.current()
            val headers = mapOf("Accept" to "application/json", "Authorization" to "Bearer $token") + if (body != null) mapOf("Content-Type" to type) else emptyMap()
            val answer = try { http.send(Ask(if (body == null) "GET" else "POST", URI("${tokens.held.origin}/account/api/$action"), headers, body)) }
                catch (e: IOException) { fail("network", "Your GoreeCloud does not answer right now.", e) }
            if (answer.status == 401 && attempt == 0) { tokens.reject(token); continue }
            if (answer.status == 200 || answer.status == 204) return answer
            parse(answer)
            when (answer.status) {
                401 -> fail("session", "You are signed out. Sign in again.")
                403 -> fail("again", "Show once more that it is you.")
                404 -> fail("gone", "This has changed in the meantime.")
                422 -> fail("picture", "This picture could not be saved. Choose another one.")
                409 -> fail("last", "This is your last way in. Add another passkey or make recovery codes first.")
                else -> fail("network", "Your GoreeCloud does not answer right now.")
            }
        }
        fail("session", "You are signed out. Sign in again.")
    }
    /** The whole answer, as text, so that it can be kept for a moment without a connection. */
    fun look(): JSONObject {
        val me = ask("me")!!
        readMe(me)
        val changes = try { ask("changes") } catch (e: Trouble) { if (e.code != "gone") throw e; null }
        return JSONObject().put("at", now()).put("me", me).put("changes", changes ?: JSONObject.NULL)
    }
    fun itWasMe(id: String) { ask("it-was-me", id) }
    /** True if a passkey was removed. */
    fun notMe(id: String): Boolean = ask("not-me", id)?.yes("removed") == true
    fun removePasskey(id: String) { ask("remove-passkey", id) }
    fun photo(): ByteArray = send("photo", null, "").also { if (it.type != "image/jpeg") fail("network", "Your GoreeCloud does not answer right now.") }.body
    fun keepPhoto(jpeg: ByteArray) { send("photo", jpeg, "image/jpeg") }
    fun removePhoto() { ask("remove-photo", body = JSONObject()) }
    fun signOut(id: String) { ask("sign-out", id) }
    fun signOutOthers() { ask("sign-out-others", body = JSONObject()) }
}
internal fun readSeen(o: JSONObject): Seen = Seen(o.whole("at") ?: 0, readMe(o.child("me") ?: fail("invalid", "Invalid answer.")), o.child("changes")?.let(::readChanges))

// --- Words ------------------------------------------------------------------------------------------------------

private fun day(at: Long, zone: ZoneId): LocalDate = Instant.ofEpochMilli(at).atZone(zone).toLocalDate()
internal fun dayName(at: Long, now: Long, zone: ZoneId = ZoneId.systemDefault()): String {
    val then = day(at, zone); val today = day(now, zone)
    return when {
        then == today -> "Today"
        then == today.minusDays(1) -> "Yesterday"
        else -> then.format(DateTimeFormatter.ofPattern(if (then.year == today.year) "MMMM d" else "MMMM d, yyyy", Locale.ENGLISH))
    }
}
internal fun clock(at: Long, zone: ZoneId = ZoneId.systemDefault(), full: Boolean = false): String =
    Instant.ofEpochMilli(at).atZone(zone).format(DateTimeFormatter.ofPattern(if (full) "HH:mm" else "h:mm a", Locale.ENGLISH))
private fun String.small() = replaceFirstChar { it.lowercaseChar() }
internal fun since(at: Long, now: Long, zone: ZoneId = ZoneId.systemDefault()) = dayName(at, now, zone).let { if (it == "Today" || it == "Yesterday") it.small() else it }
internal fun used(p: Place, now: Long): String {
    val minutes = (now / 1000 - p.used) / 60
    val ago = when { minutes < 2 -> "Used just now"; minutes < 60 -> "Used $minutes minutes ago"; minutes < 90 -> "Used an hour ago"; minutes < 24 * 60 -> "Used ${(minutes + 30) / 60} hours ago"; else -> "Used " + since(p.used * 1000, now) }
    return when { p.here -> listed(listOf("Identity") + p.apps.filter { it != "Identity" }); p.apps.isEmpty() -> ago; else -> listed(p.apps) + ". " + ago }
}
internal fun listed(names: List<String>) = if (names.size < 2) names.joinToString("") else names.dropLast(1).joinToString(", ") + " and " + names.last()
internal fun counted(n: Int) = listOf("No", "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight", "Nine").getOrElse(n) { n.toString() }

/** Short enough for a widget. */
internal fun short(c: Change): String = when (c.kind) {
    "passkey-added" -> "A passkey was added"
    "passkey-removed" -> "A passkey was removed"
    "password" -> "A new password"
    "codes" -> "New recovery codes"
    "email" -> "A new email address"
    "username" -> "A new username"
    "name" -> "A new name"
    "created" -> "Your account was created"
    "app" -> "${c.about.ifEmpty { "An app" }} was ${if (c.after.isEmpty()) "closed" else if (c.before.isEmpty()) "opened" else "changed"} for you"
    "started-over" -> "Your account was started over"
    "protected" -> "Your account was protected"
    "signed-out" -> "You were signed out everywhere"
    "unpaused" -> "A pause was ended"
    else -> "Your account changed"
}
internal fun title(c: Change) = short(c) + if (c.kind.startsWith("passkey") && c.about.isNotEmpty()) ": ${c.about}" else ""
internal fun from(c: Change): String = when {
    c.by == "admin" -> "by " + c.who.ifEmpty { "the person who runs your GoreeCloud" }
    c.by == "server" -> "by the person who runs your GoreeCloud"
    c.by != "person" -> "nobody knows from where"
    c.newDevice -> "from a device that is new for you"
    else -> c.device.ifEmpty { "device not known" }
}
/** What the dark line of the print is about. */
internal fun missing(me: Me): String = when {
    me.passkeys.isEmpty() -> "Add a passkey to complete your print. Until then, each sign-in uses up a recovery code."
    me.codes == 0 -> "Two lines are dark, because no recovery codes are left. They let you in if you lose your devices."
    me.codes <= 3 -> "One line is dark, because only ${me.codes} recovery ${if (me.codes == 1) "code is" else "codes are"} left. They let you in if you lose your devices."
    else -> "One line is dark, because you have no password."
}
internal fun initials(name: String): String {
    val words = name.split(Regex("[\\s.@_-]+")).filter { w -> w.any { it.isLetterOrDigit() } }
    return (if (words.size > 1) listOf(words.first(), words.last()) else words).joinToString("") { w -> w.first { it.isLetterOrDigit() }.toString() }.uppercase(Locale.ROOT).ifEmpty { "?" }
}
