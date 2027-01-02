// SPDX-License-Identifier: Apache-2.0
package com.goreecloud.identity

import java.text.Normalizer
import java.time.Instant
import java.time.ZoneId
import java.time.format.TextStyle
import java.util.Locale
import org.json.JSONObject

// The people and changes as the admin server describes them, and the words for them. The same words as in the web app.

internal data class WayIn(val id: String, val name: String, val added: Long)
internal data class Person(val id: String, val username: String, val name: String, val first: String, val email: String, val passkeys: List<WayIn>, val password: Long, val codes: Int,
    val setup: Boolean, val ends: Long, val ended: Boolean, val paused: Boolean, val tries: Int, val triedAt: Long, val closed: Boolean, val apps: Map<String, String>, val you: Boolean) {
    val state: State get() = State(first, passkeys.size, codes, password > 0, setup, ended, paused, closed)
}
internal data class Moment(val id: String, val at: Long, val person: String, val name: String, val kind: String, val by: String, val admin: String, val before: String, val after: String, val about: String,
    val where: String, val device: String, val address: String, val how: String, val newDevice: Boolean, val newAddress: Boolean, val seen: Long, val answer: String, val told: Long, val mine: String)
internal data class Offer(val name: String, val title: String, val about: String, val host: String, val client: String, val may: List<String>, val chosen: Boolean, val canAdmin: Boolean)
internal data class Health(val checked: Long, val backup: Long, val since: Long, val areas: Map<String, List<String>>)
internal data class Office(val people: List<Person>, val changes: List<Moment>, val apps: List<Offer>, val health: Health?, val contact: String, val identity: String, val days: Int, val allCodes: Int) {
    val me: Person? get() = people.find { it.you }
    val open: List<Moment> get() = changes.filter { it.seen == 0L }
    fun first(c: Moment) = people.find { it.id == c.person }?.first ?: c.name.substringBefore(' ')
}
/** What is known about how somebody can sign in. Enough for the print and for the words. */
internal data class State(val first: String, val passkeys: Int, val codes: Int, val password: Boolean, val setup: Boolean, val ended: Boolean, val paused: Boolean, val closed: Boolean) {
    /** What needs the administrator, short and as a part of a sentence. */
    val needs: Pair<String, String>? get() = when {
        closed -> "This account is closed" to "is closed"
        paused -> "Paused for a few minutes after wrong passwords" to "is paused"
        ended -> "The first password has ended" to "needs a new first password"
        setup -> null
        passkeys == 0 -> "No passkey" to "has no passkey"
        codes <= 3 -> (if (codes == 0) "No recovery codes left" else "Only ${some(codes, "recovery code")} left") to (if (codes == 0) "has no codes left" else "has ${some(codes, "code")} left")
        else -> null
    }
    /** The five lines of the print, or null while the account is not set up. */
    val lines: List<Boolean>? get() = if (setup && passkeys == 0) null else listOf(password && !setup, passkeys > 0, passkeys > 0, codes > 0, codes > 3)
}

private fun readPerson(p: JSONObject) = Person(p.text("id").orEmpty(), clean(p.text("username")), clean(p.text("name")), clean(p.text("first")).ifEmpty { clean(p.text("username")) }, clean(p.text("email"), 254),
    p.each("passkeys").map { WayIn(it.text("id").orEmpty(), clean(it.text("name")).ifEmpty { "Passkey" }, it.whole("added") ?: 0) }, p.whole("password") ?: 0, p.whole("codes")?.toInt() ?: 0,
    p.yes("setup"), p.whole("ends") ?: 0, p.yes("ended"), p.yes("paused"), p.whole("tries")?.toInt() ?: 0, p.whole("triedAt") ?: 0, p.yes("closed"),
    p.child("apps")?.let { a -> a.keys().asSequence().associateWith { a.text(it).orEmpty() } }.orEmpty(), p.yes("you"))
private fun readMoment(c: JSONObject) = Moment(c.text("id").orEmpty(), c.whole("at") ?: 0, c.text("person").orEmpty(), clean(c.text("name")), c.text("kind").orEmpty(), c.text("by").orEmpty(), c.text("admin").orEmpty(),
    clean(c.text("before"), 254), clean(c.text("after"), 254), clean(c.text("about")), c.text("where").orEmpty(), clean(c.text("device")), clean(c.text("address")), c.text("how").orEmpty(), c.yes("newDevice"), c.yes("newAddress"),
    c.whole("seen") ?: 0, c.text("answer").orEmpty(), c.whole("told") ?: 0, c.text("mine").orEmpty())
internal fun readOffice(o: JSONObject): Office = Office(o.each("people").map(::readPerson), o.each("changes").map(::readMoment),
    o.each("apps").map { a -> Offer(clean(a.text("name")), clean(a.text("title")), clean(a.text("about")), clean(a.text("host"), 254), a.text("client").orEmpty(), a.words("may").map { clean(it, 300) }, a.child("roles")?.text("user")?.isNotEmpty() == true, a.child("roles")?.text("admin")?.isNotEmpty() == true) },
    o.child("health")?.let { h -> Health(h.whole("checked") ?: 0, h.whole("backup") ?: 0, h.whole("since") ?: 0, h.child("areas")?.let { a -> a.keys().asSequence().associateWith { n -> a.words(n).map { clean(it, 300) } } }.orEmpty()) },
    clean(o.text("contact"), 254), clean(o.text("identity"), 254).ifEmpty { fail("invalid", "Identity Admin did not answer as expected.") }, o.whole("days")?.toInt() ?: 3, (o.whole("allCodes") ?: 12).toInt().coerceIn(1, 100))

internal data class Place(val title: String, val about: String, val used: Long)
internal fun readPlaces(o: JSONObject): List<Place> = o.each("sessions").map { s ->
    val device = clean(s.text("device")); val apps = s.words("apps").map { clean(it) }
    Place(device.ifEmpty { if (apps.isEmpty()) "A browser" else listed(apps) }, if (device.isEmpty()) "" else listed(apps), s.whole("used") ?: 0)
}
/** The first password, shown once. "why" says what it is for. */
internal data class Handed(val first: String, val username: String, val word: String, val address: String, val ends: Long, val why: Why) {
    enum class Why(val heading: String) { New("account is ready"), Protected("account is protected"), Over("new first password") }
    override fun toString() = "Handed($username)" // Never the password.
}
internal fun readHanded(o: JSONObject?, why: Handed.Why): Handed {
    val word = o?.text("password")?.takeIf { Regex("[a-z0-9-]{16,64}").matches(it) } ?: fail("half", "Only a part of this worked. Look at the account, and do it again.")
    return Handed(clean(o.text("first")), clean(o.text("username")), word, clean(o.text("address"), 254), o.whole("ends") ?: 0, why)
}

// --- News: what a phone may know while nobody is signed in ---------------------------------------------------------
internal data class Hint(val id: String, val at: Long, val kind: String, val first: String, val by: String, val newDevice: Boolean, val newAddress: Boolean, val mine: String)
internal data class News(val at: Long, val people: List<State>, val changes: List<Hint>, val checked: Long, val backup: Long, val wrong: List<String>, val health: Boolean) {
    val odd: List<Hint> get() = changes.filter { strange(it.first, it.by, it.newDevice, it.newAddress, it.mine).isNotEmpty() }
    val open: List<State> get() = people.filter { it.needs != null }
    val count: Int get() = open.size + odd.size
}
internal fun readNews(o: JSONObject): News = o.child("health").let { h ->
    News(o.whole("now") ?: 0, o.each("people").map { State(clean(it.text("first")), it.whole("passkeys")?.toInt() ?: 0, it.whole("codes")?.toInt() ?: 0, it.yes("password"), it.yes("setup"), it.yes("ended"), it.yes("paused"), it.yes("closed")) },
        o.each("changes").map { Hint(it.text("id").orEmpty(), it.whole("at") ?: 0, it.text("kind").orEmpty(), clean(it.text("first")), it.text("by").orEmpty(), it.yes("newDevice"), it.yes("newAddress"), it.text("mine").orEmpty()) },
        h?.whole("checked") ?: 0, h?.whole("backup") ?: 0, h?.words("wrong").orEmpty(), h != null)
}

// --- Words ------------------------------------------------------------------------------------------------------------
internal fun some(n: Int, one: String, many: String = one + "s") = "$n ${if (n == 1) one else many}"
internal fun title(kind: String, first: String, about: String = "", after: String = "", full: String = first): String = when (kind) {
    "created" -> "$full’s account was created"
    "name" -> "$first has a new name"
    "username" -> "$first has a new username"
    "email" -> "$first has a new email address"
    "password" -> "$first has a new password"
    "passkey-added" -> "$first has a new passkey"
    "passkey-removed" -> "$first’s passkey was removed"
    "codes" -> "$first has new recovery codes"
    "app" -> if (about.isEmpty()) "$first’s apps changed" else if (after.isNotEmpty()) "$first may use $about" else "$first may not use $about any more"
    "started-over" -> "$first’s account was started over"
    "protected" -> "$first’s account was protected"
    "signed-out" -> "$first was signed out everywhere"
    "unpaused" -> "$first’s pause was ended"
    "deleted" -> "$full’s account was deleted"
    else -> "$first’s account changed"
}
internal fun title(c: Moment) = if (c.kind == "app" && c.how == "time") "${c.name.substringBefore(' ')}’s time with ${c.about} is over" else if (c.kind == "until") "The time ${c.name.substringBefore(' ')} has ${c.about} changed" else if (c.kind == "app" && c.by == "person" && c.after.isEmpty()) "${c.name.substringBefore(' ')} gave up ${c.about}" else title(c.kind, c.name.substringBefore(' '), c.about, c.after, c.name)
internal fun strange(first: String, by: String, newDevice: Boolean, newAddress: Boolean, mine: String): String = when {
    mine == "no" -> "$first says that this was somebody else"
    by == "unknown" -> "Identity did not record who did this"
    newDevice -> "From a device that is new for $first"
    newAddress -> "From a network address that is new for $first"
    else -> ""
}
internal fun strange(c: Moment, first: String) = strange(first, c.by, c.newDevice, c.newAddress, c.mine)
/** The second line of a change in the list. */
internal fun about(c: Moment): String = clock(c.at) + (if (c.about.isNotEmpty() && c.kind.startsWith("passkey")) ": ${c.about}" else "") + when (c.by) { "admin" -> ", in Identity Admin"; "server" -> ", with a command on the server"; else -> "" } +
    if (c.before.isNotEmpty() && c.after.isNotEmpty() && c.kind != "app") ". ${c.before} is now ${c.after}" else ""
internal fun what(c: Moment): String = when (c.kind) {
    "passkey-added" -> "A passkey was added" + if (c.about.isEmpty()) "" else ": ${c.about}"
    "passkey-removed" -> "A passkey was removed" + if (c.about.isEmpty()) "" else ": ${c.about}"
    "password" -> "A new password"
    "codes" -> "New recovery codes"
    "email", "username", "name" -> c.after.ifEmpty { title(c) }
    else -> title(c)
}
internal fun proof(how: String) = when (how) { "webauthn-passwordless" -> "A passkey"; "recovery-authn-codes" -> "Password and a recovery code"; "password" -> "Password"; "just-before" -> "A complete sign-in just before"; else -> "Not known" }

internal fun day(at: Long, now: Long, zone: ZoneId = ZoneId.systemDefault()): String = Instant.ofEpochMilli(at).atZone(zone).toLocalDate().let { d ->
    val today = Instant.ofEpochMilli(now).atZone(zone).toLocalDate()
    when (d) { today -> "today"; today.plusDays(1) -> "tomorrow"; else -> "on " + d.dayOfWeek.getDisplayName(TextStyle.FULL, Locale.ENGLISH) }
}
/** "on Wednesday, 7:10 PM" */
internal fun until(at: Long, now: Long, zone: ZoneId = ZoneId.systemDefault()) = "${day(at, now, zone)}, ${clock(at, zone)}"
internal fun ago(at: Long, now: Long): String = ((now - at) / 60_000).let { m ->
    when { m < 2 -> "Used just now"; m < 60 -> "Used $m minutes ago"; m < 90 -> "Used an hour ago"; m < 24 * 60 -> "Used ${(m + 30) / 60} hours ago"; else -> "Used " + since(at, now) }
}
internal fun state(p: Person, now: Long): String = p.state.needs?.first
    ?: if (p.setup) "Not finished setting up." + (if (p.ends > 0) " The first password ends ${until(p.ends, now)}" else "") else "${some(p.passkeys.size, "passkey")}, ${some(p.codes, "code")} left"

/** What the first page says: how many things need a look, and which. */
internal fun summary(o: Office): Pair<String, String> {
    val open = o.people.filter { it.state.needs != null }; val odd = o.open.filter { strange(it, o.first(it)).isNotEmpty() }
    val n = open.size + odd.size
    if (n == 0) return "All is well" to if (o.open.isEmpty()) "Nothing needs you." else "${counted(o.open.size)} ${if (o.open.size == 1) "change is" else "changes are"} new."
    val words = open.map { "${it.first} ${it.state.needs!!.second}." } + when (odd.size) { 0 -> emptyList(); 1 -> listOf("${o.first(odd[0])}’s account changed in an unusual way."); else -> listOf("${counted(odd.size)} changes are unusual.") }
    return "${counted(n)} ${if (n == 1) "thing" else "things"} to look at" to words.take(3).joinToString(" ")
}

// --- A new person -------------------------------------------------------------------------------------------------------
/** "named": the person at the phone chose the username. */
internal data class Newcomer(val first: String = "", val last: String = "", val username: String = "", val email: String = "", val apps: Map<String, String> = emptyMap(), val named: Boolean = false)
private val USERNAME = Regex("[a-z][a-z0-9-]{2,63}")
internal val EMAIL = Regex("[A-Za-z0-9._+-]{1,64}@(?:[a-z0-9-]+\\.)+[a-z]{2,63}")
private fun goodName(name: String) = name.isNotEmpty() && name.codePointCount(0, name.length) <= 60 && name.none { it.isISOControl() || it in "<>&\"$%!" }
/** What is wrong with it, by field. The server decides in the end; this only saves a way there. */
internal fun wrong(n: Newcomer, taken: List<Person>): Map<String, String> = buildMap {
    if (!goodName(n.first.trim())) put("first", if (n.first.isBlank()) "Needed" else "Letters only")
    if (!goodName(n.last.trim())) put("last", if (n.last.isBlank()) "Needed" else "Letters only")
    if (!USERNAME.matches(n.username)) put("username", "3 or more small letters, digits or hyphens. It begins with a letter")
    else if (taken.any { it.username == n.username }) put("username", "This username is taken")
    val email = n.email.trim()
    if (!EMAIL.matches(email.lowercase(Locale.ROOT))) put("email", "This is no email address") else if (taken.any { it.email.equals(email, true) }) put("email", "This email address is taken")
}
/** A username from the name: "Zoë Lee" becomes "zoe", or "zoe-lee" when there is one already. */
internal fun usernameFor(first: String, last: String, taken: List<Person>): String {
    fun plain(t: String) = Normalizer.normalize(t, Normalizer.Form.NFD).lowercase(Locale.ROOT).replace("ß", "ss").replace("ø", "o").replace("ł", "l").filter { it in 'a'..'z' || it in '0'..'9' }.trimStart { it.isDigit() }.take(30)
    val a = plain(first); val b = plain(last); val names = taken.map { it.username }.toSet()
    if (a.isEmpty()) return ""
    val tries = listOf(a, "$a-$b") + List(98) { "$a${it + 2}" }
    return tries.firstOrNull { USERNAME.matches(it) && !it.endsWith("-") && it !in names } ?: ""
}
