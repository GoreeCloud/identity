// SPDX-License-Identifier: Apache-2.0
package com.goreecloud.identity

import java.io.IOException
import java.net.URI
import java.net.URLDecoder
import org.json.JSONArray
import org.json.JSONObject

/** Answers the way Identity and Identity Admin do, for invented people. It knows one passkey and one administrator. */
internal class FixtureOffice(private val scene: String = "well", private val now: () -> Long = System::currentTimeMillis) : Http {
    var down = false
    var stranger = false
    /** A passkey that Identity does not know. */
    var unknown = false
    var fresh = true
    val asked = mutableListOf<String>()
    val sent = mutableListOf<Ask>()
    private val admin = "identity-admin.example.org"; private val identity = "identity.example.org"
    private val realm = "https://$identity/realms/personal"
    private val day = 86_400_000L; private val hour = 3_600_000L
    private var open = false; private var sitting = 0
    private var newsKey: String? = null

    private fun obj(vararg fields: Pair<String, Any>) = JSONObject().apply { for ((name, value) in fields) put(name, value) }
    private fun passkey(id: String, name: String, days: Int) = obj("id" to id, "name" to name, "added" to now() - days * day)
    private fun person(id: String, first: String, last: String, keys: List<JSONObject>, codes: Int, drive: String = "user") = obj("id" to id, "username" to first.lowercase(), "name" to "$first $last", "first" to first, "email" to "${first.lowercase()}@example.org",
        "passkeys" to JSONArray(keys), "password" to now() - 6 * day, "codes" to codes, "apps" to obj("drive" to drive))
    private val people = mutableListOf(
        person("alex-0000-0000", "Alex", "Morgan", listOf(passkey("k1", "Blue phone", 20)), 10, "admin").put("you", true),
        person("robin-0000-000", "Robin", "Morgan", listOf(passkey("k2", "Pixel", 6)) + if (scene == "busy") emptyList() else listOf(passkey("k3", "Laptop", 4)), if (scene == "busy") 3 else 12),
        if (scene == "busy") person("sam-0000-00000", "Sam", "Rivera", listOf(passkey("k4", "Galaxy", 0)), 12) else person("sam-0000-00000", "Sam", "Rivera", emptyList(), 0, "").put("setup", true).put("ends", now() + 3 * day)).apply {
        if (scene == "busy") add(person("casey-0000-000", "Casey", "Lee", listOf(passkey("k5", "Phone", 1)), 12))
        if (scene == "paused") this[1].put("paused", true).put("tries", 5).put("triedAt", now() - 60_000)
        if (scene == "new" || scene == "setup") removeAll { !it.optBoolean("you") }
    }
    private fun change(id: String, person: String, name: String, kind: String, by: String, ago: Long, seen: Boolean) = obj("id" to id, "person" to person, "name" to name, "kind" to kind, "by" to by, "at" to now() - ago).apply { if (seen) put("seen", now() - ago + 60_000).put("answer", "known") }
    private val changes = mutableListOf<JSONObject>().apply {
        val busy = scene == "busy"
        if (busy) add(change("change-galaxy", "sam-0000-00000", "Sam Rivera", "passkey-added", "person", 32 * 60_000L, false).put("about", "Galaxy").put("device", "Chrome on Android").put("newDevice", true).put("how", "recovery-authn-codes").put("address", "203.0.113.24").put("where", "identity-account"))
        if (scene != "new" && scene != "setup") {
            add(change("change-codes", "robin-0000-000", "Robin Morgan", "codes", "person", 10 * hour, !busy).put("device", "Firefox on Linux").put("how", "webauthn-passwordless"))
            add(change("change-drive", "robin-0000-000", "Robin Morgan", "app", "admin", 22 * hour, true).put("admin", "alex-0000-0000").put("about", "Drive").put("before", "").put("after", "user"))
            add(change("change-email", "robin-0000-000", "Robin Morgan", "email", "server", 30 * hour, true).put("before", "robin@old.example.org").put("after", "robin@example.org"))
        }
    }
    private val apps = JSONArray(listOf(
        obj("name" to "drive", "title" to "Drive", "about" to "Files", "client" to "drive-app", "host" to "drive.example.org", "may" to JSONArray(listOf("see your name and username")), "roles" to obj("user" to "u", "admin" to "a")),
        obj("name" to "notify", "title" to "Notify", "about" to "Alerts on the phone", "client" to "notify-app", "roles" to obj("user" to "identityUse"), "phone" to true, "may" to JSONArray(listOf("see your username"))),
        obj("name" to "search", "title" to "Search", "about" to "Private search", "client" to "search-web", "host" to "search.example.org", "may" to JSONArray(listOf("see your username")))))
    private val late = if (scene == "busy") listOf("the last backup is older than 36 hours") else emptyList()
    private fun health() = obj("checked" to now() - 20 * 60_000, "backup" to now() - 7 * hour, "since" to now() - 2 * day, "areas" to obj("rules" to JSONArray(), "apps" to JSONArray(), "backup" to JSONArray(late), "first" to JSONArray(), "closed" to JSONArray()))

    private fun said(status: Int, body: Any) = Answer(status, "application/json", body.toString().toByteArray())
    private fun wrong(status: Int, why: String) = said(status, obj("error" to why))
    private fun to(status: Int, where: String, vararg cookies: String) = Answer(status, null, byteArrayOf(), cookies.toList(), where)
    private fun html(text: String, status: Int = 200, vararg cookies: String) = Answer(status, "text/html", text.toByteArray(), cookies.toList())
    private fun handed(p: JSONObject) = said(200, obj("first" to p.getString("first"), "username" to p.getString("username"), "password" to WORD, "address" to identity, "ends" to now() + 3 * day))
    /** What the sign-in page says. Tests change it. */
    var signInPage = page()
    fun otherPage(challenge: String = CHALLENGE, site: String = identity, action: String = "$realm/login-actions/authenticate?session_code=a") { signInPage = page(challenge, site, action) }
    private fun page(challenge: String = CHALLENGE, site: String = identity, action: String = "$realm/login-actions/authenticate?session_code=a&amp;execution=b") =
        "<html><form id=\"webauth\" action=\"$action\" method=\"post\" hidden></form><script type=\"module\">const args = {\n challenge : \"$challenge\",\n userVerification : \"required\",\n rpId : \"$site\",\n};</script></html>"

    override fun send(ask: Ask): Answer {
        asked += "${ask.method} ${ask.url.host} ${ask.url.path}"; sent += ask
        if (down) throw IOException("no line")
        val path = ask.url.path.orEmpty(); val cookies = ask.headers["Cookie"].orEmpty(); val body = ask.body?.let { String(it) }.orEmpty()
        return when (ask.url.host) { identity -> atIdentity(path, cookies, body); admin -> atAdmin(ask, path, cookies, body); else -> html("", 404) }
    }
    private fun atIdentity(path: String, cookies: String, body: String): Answer = when {
        path.endsWith("/auth") -> html(signInPage, 200, "AUTH_SESSION_ID=s1; Path=/realms/personal/; Secure; HttpOnly")
        path.endsWith("/authenticate") -> if ("AUTH_SESSION_ID=s1" !in cookies || unknown) html("<html>no</html>", 400) else {
            check(listOf("clientDataJSON=", "signature=", "credentialId=").all { it in body })
            to(302, "https://$admin/signed-in?code=abc&state=t1", "KEYCLOAK_IDENTITY=i1; Secure")
        }
        path.endsWith("/logout") -> html("<form action=\"$realm/protocol/openid-connect/logout/logout-confirm?client_id=identity-admin\" method=\"POST\"><input type=\"hidden\" name=\"session_code\" value=\"xyz\"></form>")
        else -> html("")
    }
    private fun atAdmin(ask: Ask, path: String, cookies: String, body: String): Answer {
        val inside = open && "$ADMIN_COOKIE=door$sitting" in cookies
        return when {
            path == "/sign-in" -> to(303, "$realm/protocol/openid-connect/auth?client_id=identity-admin&state=t1", "$ADMIN_COOKIE-try=t1; Path=/; Secure; HttpOnly")
            path == "/signed-in" -> if ("$ADMIN_COOKIE-try=t1" !in cookies) to(303, "/signed-out#unfinished") else if (stranger) to(303, "/signed-out#not-allowed") else {
                sitting++; open = true; fresh = true
                to(303, "/", "$ADMIN_COOKIE=door$sitting; Path=/; Secure; HttpOnly", "$ADMIN_COOKIE-try=; Max-Age=0")
            }
            path == "/api/news" -> if (newsKey == null || ask.headers["Authorization"] != "Bearer $newsKey") wrong(401, "sign-in") else said(200, news())
            path == "/api/unwatch" -> { newsKey = null; said(200, "true") }
            !inside -> wrong(401, "sign-in")
            ask.method == "POST" && (ask.headers["Origin"] != "https://$admin" || ask.headers["Sec-Fetch-Site"] != "same-origin" || ask.headers["Content-Type"] != "application/json") -> wrong(400, "request")
            else -> inside(ask.method, path.removePrefix("/api/"), ask.url, if (body.isEmpty()) JSONObject() else JSONObject(body))
        }
    }
    private fun news() = obj("now" to now(), "people" to JSONArray(people.map { p -> obj("first" to p.getString("first"), "passkeys" to p.getJSONArray("passkeys").length(), "codes" to p.getInt("codes"), "password" to true, "setup" to p.optBoolean("setup")) }),
        "changes" to JSONArray(changes.filter { !it.has("seen") }.map { c -> JSONObject(c.toString()).put("first", c.getString("name").substringBefore(' ')) }), "health" to obj("checked" to now(), "backup" to now() - 7 * hour, "wrong" to JSONArray(if (late.isEmpty()) emptyList<String>() else listOf("backup"))))
    private fun find(id: String) = people.first { it.getString("id") == id }
    private fun inside(method: String, action: String, at: URI, o: JSONObject): Answer {
        if (method == "POST" && !fresh && action in setOf("add", "app", "lost", "start-over", "protect", "contact", "watch")) return wrong(403, "sign-in-again")
        return when (action) {
            "everything" -> said(200, obj("people" to JSONArray(people), "changes" to JSONArray(changes), "apps" to apps, "health" to health(), "contact" to "alex@example.org", "identity" to identity, "days" to 3, "allCodes" to 12, "now" to now(), "guides" to JSONArray()))
            "person" -> said(200, obj("sessions" to JSONArray(if (find(URLDecoder.decode(at.rawQuery.substringAfter("id="), "UTF-8")).optBoolean("setup")) emptyList() else listOf(
                obj("device" to "Chrome on Android", "apps" to JSONArray(listOf("Drive")), "used" to now() - 20 * 60_000), obj("device" to "Firefox on Linux", "apps" to JSONArray(listOf("My account")), "used" to now() - day)))))
            "watch" -> { newsKey = "k".repeat(43); said(200, obj("key" to newsKey!!)) }
            "add" -> if (people.any { it.getString("username") == o.getString("username") }) wrong(409, "taken") else {
                val new = person("new-${o.getString("username")}-0000", o.getString("first"), o.getString("last"), emptyList(), 0, o.getJSONObject("apps").optString("drive")).put("username", o.getString("username")).put("email", o.getString("email")).put("setup", true).put("ends", now() + 3 * day)
                people += new; handed(new)
            }
            "app" -> { find(o.getString("id")).getJSONObject("apps").put(o.getString("app"), o.getString("as")); said(200, "true") }
            "lost" -> { find(o.getString("id")).put("passkeys", JSONArray()); said(200, "true") }
            "sign-out", "unpause" -> { find(o.getString("id")).put("paused", false); said(200, "true") }
            "start-over" -> handed(find(o.getString("id")).put("passkeys", JSONArray()).put("codes", 0).put("setup", true))
            "protect" -> changes.first { it.getString("id") == o.getString("change") }.let { c -> c.put("seen", now()).put("answer", "protected"); handed(find(c.getString("person"))) }
            "known" -> { changes.first { it.getString("id") == o.getString("change") }.put("seen", now()).put("answer", "known"); said(200, "true") }
            "backup", "check", "contact" -> said(200, obj("asked" to now() - 30 * 60_000))
            "leave" -> { open = false; said(200, obj("to" to "$realm/protocol/openid-connect/logout?client_id=identity-admin")) }
            else -> wrong(404, "not-found")
        }
    }
    companion object {
        private const val CHALLENGE = "c2l4dGVlbi1jaGFyYWN0ZXJz"
        /** Invented, in the shape of a real first password. */
        const val WORD = "mfta-rkwe-znuh-cbyp-tqsx"
        /** What Android would answer. The signature is no real one. */
        const val ANSWER = """{"id":"cred-1","rawId":"cred-1","type":"public-key","response":{"clientDataJSON":"eyJ0eXBlIjoid2ViYXV0aG4uZ2V0In0","authenticatorData":"YXV0aA","signature":"c2ln","userHandle":"YWxleA"}}"""
    }
}
