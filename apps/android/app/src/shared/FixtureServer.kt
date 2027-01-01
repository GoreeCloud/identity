// SPDX-License-Identifier: Apache-2.0
package com.goreecloud.identity

import java.io.IOException
import java.util.Base64
import org.json.JSONArray
import org.json.JSONObject

/** Answers the way Identity and My account's interface do, for invented people. */
internal class FixtureServer(private val scene: String = "complete", private val now: () -> Long = System::currentTimeMillis) : Http {
    var nonce: () -> String = { "" }
    var down = false
    var fresh = false
    var refuse: Int? = null
    var record = true
    var photo: ByteArray? = null; var placed = 0L
    val asked = mutableListOf<String>()
    private val base = "https://identity.example.org/realms/personal"
    private val day = 86_400_000L
    private val keys = mutableListOf(key("this-phone-key", "Blue phone", 5), key("oneplus-key-1", "OnePlus", 3)).apply { if (scene == "new") add(key("pixel-key-001", "Pixel", 0)) }
    private var codes = if (scene == "codes") 2 else 12
    private val places = mutableListOf(place("here-session", "Identity on Android", listOf("Identity", "Drive", "Notify"), 0, true), place("linux-session", "Firefox on Linux", listOf("Drive"), 2 * 3600, false), place("windows-session", "Chrome on Windows", listOf("Search"), 3 * 86_400, false))
    private val changes = mutableListOf<JSONObject>().apply {
        if (scene == "new") add(change("change-pixel", 6 * 60_000L, "passkey-added", "person", "Pixel").put("device", "Chrome on Android").put("newDevice", true).put("asks", true))
        add(change("change-oneplus", 3 * day, "passkey-added", "person", "OnePlus").put("device", "OnePlus"))
        add(change("change-codes", 5 * day, "codes", "person").put("device", "Chrome on Android")); add(change("change-word", 5 * day + 240_000, "password", "person").put("device", "Chrome on Android"))
        add(change("change-drive", 6 * day, "app", "admin", "Drive").put("who", "Alex").put("after", "user")); add(change("change-made", 6 * day + 480_000, "created", "admin").put("who", "Alex"))
    }
    private fun key(id: String, name: String, days: Int) = JSONObject().put("id", id).put("name", name).put("added", now() - days * day)
    private fun place(id: String, title: String, apps: List<String>, ago: Int, here: Boolean) = JSONObject().put("id", id).put("title", title).put("apps", JSONArray(apps)).put("used", now() / 1000 - ago).put("here", here)
    private fun change(id: String, ago: Long, kind: String, by: String, about: String = "") = JSONObject().put("id", id).put("at", now() - ago).put("kind", kind).put("by", by).put("about", about)
    private fun said(status: Int, body: JSONObject) = Answer(status, "application/json", body.toString().toByteArray())
    private fun wrong(status: Int, why: String) = said(status, JSONObject().put("error", why))
    private fun me() = JSONObject().put("username", "robin").put("first", "Robin").put("name", "Robin Morgan").put("email", "robin@example.org").put("contact", "alex@example.org").put("allCodes", 12).put("photos", true).put("photo", placed)
        .put("ways", JSONObject().put("passkeys", JSONArray(keys)).put("password", now() - 5 * day).put("codes", codes)).put("sessions", JSONArray(places))
        .put("apps", JSONArray(listOf(Triple("GoreeCloud Drive", "Your files", "drive"), Triple("GoreeCloud Notify", "Your alerts", "notify"), Triple("GoreeCloud Search", "Your private search", "search"))
            .map { (t, a, i) -> JSONObject().put("title", t).put("about", a).put("icon", i).put("url", "https://$i.example.org/") }))
    private fun list() = JSONObject().put("changes", JSONArray(changes))

    override fun send(ask: Ask): Answer {
        val path = ask.url.path
        asked += "${ask.method} $path"
        if (down) throw IOException("no line")
        if (ask.url.host != "identity.example.org") return Answer(404, "text/html")
        refuse?.let { if (path.startsWith("/account/api/")) return wrong(it, "refused") }
        val id = ask.body?.takeIf { ask.headers["Content-Type"] == "application/json" }?.let { JSONObject(String(it)).optString("id") }.orEmpty()
        return when {
            path.endsWith("/.well-known/openid-configuration") -> said(200, JSONObject().put("issuer", base).put("authorization_endpoint", "$base/protocol/openid-connect/auth").put("token_endpoint", "$base/protocol/openid-connect/token")
                .put("revocation_endpoint", "$base/protocol/openid-connect/revoke").put("code_challenge_methods_supported", JSONArray(listOf("plain", "S256"))))
            path.endsWith("/token") -> {
                if ("grant_type=authorization_code" in String(ask.body!!)) fresh = true
                val claims = JSONObject().put("iss", base).put("aud", CLIENT).put("sub", "robin").put("exp", now() / 1000 + 300).put("iat", now() / 1000).put("nonce", nonce())
                said(200, JSONObject().put("access_token", "token-${asked.size}").put("refresh_token", "renew-${asked.size}").put("token_type", "Bearer").put("expires_in", 300)
                    .put("id_token", "e30." + Base64.getUrlEncoder().withoutPadding().encodeToString(claims.toString().toByteArray()) + ".c2ln"))
            }
            path.endsWith("/revoke") -> Answer(200, null)
            ask.headers["Authorization"] == null -> wrong(401, "sign-in")
            path.endsWith("/me") -> said(200, me())
            !record && (path.endsWith("/changes") || path.endsWith("-me")) -> wrong(404, "not-found")
            path.endsWith("/changes") -> said(200, list())
            path.endsWith("/photo") -> if (ask.method == "GET") photo?.let { Answer(200, "image/jpeg", it) } ?: wrong(404, "not-found") else if (ask.headers["Content-Type"] != "image/jpeg" || ask.body!!.size > 512 * 1024) wrong(422, "photo") else { photo = ask.body; placed = now(); Answer(204, null) }
            path.endsWith("/remove-photo") -> { photo = null; placed = 0; Answer(204, null) }
            path.endsWith("/it-was-me") -> { changes.first { it.getString("id") == id }.put("asks", false).put("mine", "yes"); said(200, list()) }
            path.endsWith("/not-me") -> if (!fresh) wrong(403, "sign-in-again") else {
                val one = changes.first { it.getString("id") == id }.put("asks", false).put("mine", "no")
                val removed = keys.removeAll { it.getString("name") == one.optString("about") }
                places.removeAll { !it.getBoolean("here") }
                said(200, list().put("removed", removed))
            }
            path.endsWith("/remove-passkey") -> if (!fresh) wrong(403, "sign-in-again") else { keys.removeAll { it.getString("id") == id }; places.removeAll { !it.getBoolean("here") }; Answer(204, null) }
            path.endsWith("/sign-out") -> { places.removeAll { it.getString("id") == id }; Answer(204, null) }
            path.endsWith("/sign-out-others") -> { places.removeAll { !it.getBoolean("here") }; Answer(204, null) }
            else -> wrong(404, "not-found")
        }
    }
}
