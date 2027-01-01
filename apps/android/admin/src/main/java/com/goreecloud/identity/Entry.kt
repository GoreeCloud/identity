// SPDX-License-Identifier: Apache-2.0
package com.goreecloud.identity

import java.io.IOException
import java.net.URI
import java.net.URLEncoder
import org.json.JSONArray
import org.json.JSONObject

/*
 * Signing in to Identity Admin without a browser. The app walks the same way as the web page does: the admin
 * server sends it to Identity's sign-in page, Android asks for the passkey, and Identity sends it back with a
 * code that only the admin server can use. No password is ever typed here, and no web page is shown.
 *
 * "away": the private network is missing. "stranger": not an administrator. "nobody": the wrong address.
 */

/** Cookies of one sign-in. Each goes only to the host that set it. They are in memory and nowhere else. */
internal class Jar {
    private val held = HashMap<String, LinkedHashMap<String, String>>()
    fun take(host: String, lines: List<String>) {
        for (line in lines) {
            val parts = line.split(';')
            val name = parts[0].substringBefore('=').trim()
            val value = parts[0].substringAfter('=', "").trim()
            if (name.isEmpty() || value.length > 16_384 || (name + value).any { it.code !in 33..126 || it == ';' }) continue
            val over = parts.drop(1).any { p -> p.trim().lowercase().let { it.startsWith("max-age=") && (it.substringAfter('=').toLongOrNull() ?: 0) <= 0 || it.startsWith("expires=") && "1970" in it } }
            val own = held.getOrPut(host) { LinkedHashMap() }
            if (over || value.isEmpty()) own.remove(name) else if (own.size < 50) own[name] = value
        }
    }
    fun give(host: String): String? = held[host]?.takeIf { it.isNotEmpty() }?.entries?.joinToString("; ") { "${it.key}=${it.value}" }
    fun has(host: String, name: String) = held[host]?.containsKey(name) == true
}

/** What Android has to answer: the question of Identity's sign-in page. */
internal class Question(val request: String, val action: URI, val jar: Jar)
/** An open sign-in: the admin server knows it by its cookie, Identity by its own. */
internal class Sitting(val admin: URI, val identity: URI, val jar: Jar)

internal const val ADMIN_COOKIE = "__Host-identity-admin"
private const val MOST_STEPS = 8
private val SIGNED = Regex("[A-Za-z0-9_-]{1,8192}")
private val PAGE = mapOf("Accept" to "text/html,application/xhtml+xml")
private val FORM = PAGE + ("Content-Type" to "application/x-www-form-urlencoded")

private fun URI.belongsTo(origin: URI): Boolean =
    scheme == "https" && rawUserInfo == null && host != null && host == origin.host &&
        (if (port == -1) 443 else port) == (if (origin.port == -1) 443 else origin.port)

internal class Entry(private val http: Http) {
    private fun ask(jar: Jar, method: String, at: URI, headers: Map<String, String> = PAGE, body: ByteArray? = null): Answer {
        val cookies = jar.give(at.host)
        val answer = try { http.send(Ask(method, at, if (cookies == null) headers else headers + ("Cookie" to cookies), body)) }
            catch (e: IOException) { fail("away", "Nothing answers there.", e) }
        jar.take(at.host, answer.cookies)
        return answer
    }
    private fun away(at: URI, answer: Answer): URI = try { at.resolve(answer.location ?: fail("invalid", STRANGE)) } catch (e: IllegalArgumentException) { fail("invalid", STRANGE, e) }

    /** Goes to the sign-in page and reads its question. */
    fun begin(admin: URI): Question {
        val jar = Jar()
        val first = ask(jar, "GET", admin.resolve("/sign-in"))
        when {
            first.status == 403 -> fail("away", "Only on your private network.")
            first.status == 429 || first.status >= 500 -> fail("network", "Identity Admin does not answer right now.")
            first.status != 303 && first.status != 302 -> fail("nobody", "There is no Identity Admin at this address.")
        }
        var at = away(admin, first)
        val identity = at
        if (at.scheme != "https" || at.host == null || at.rawUserInfo != null || at.host == admin.host || !Regex("/realms/[a-z]+/protocol/openid-connect/auth").matches(at.path.orEmpty())) fail("nobody", "There is no Identity Admin at this address.")
        repeat(MOST_STEPS) {
            val page = ask(jar, "GET", at)
            if (page.status == 429) fail("network", "Too many tries. Wait a few minutes.")
            if (page.status >= 500) fail("network", "Your GoreeCloud does not answer right now.")
            if (page.status == 200) return read(String(page.body), identity, jar)
            if (page.status !in 301..303) fail("invalid", STRANGE)
            at = away(at, page)
            if (!at.belongsTo(identity)) fail("invalid", STRANGE)
        }
        fail("invalid", STRANGE)
    }
    private fun read(page: String, identity: URI, jar: Jar): Question {
        fun find(pattern: String) = Regex(pattern).findAll(page).map { it.groupValues[1] }.distinct().toList().singleOrNull() ?: fail("invalid", STRANGE)
        val action = try { identity.resolve(find("<form id=\"webauth\" action=\"([^\"]{1,4096})\"").replace("&amp;", "&")) } catch (e: IllegalArgumentException) { fail("invalid", STRANGE, e) }
        val challenge = find("\\bchallenge : \"([A-Za-z0-9_-]{16,512})\""); val site = find("\\brpId : \"([a-z0-9.-]{1,253})\"")
        // A passkey is asked for only on behalf of the page that asked, and the answer goes only there.
        if (!action.belongsTo(identity) || action.rawPath != identity.rawPath.substringBefore("/protocol/") + "/login-actions/authenticate" || site != identity.host) fail("invalid", STRANGE)
        return Question(JSONObject().put("challenge", challenge).put("rpId", site).put("userVerification", "required").put("timeout", 300_000).put("allowCredentials", JSONArray()).toString(), action, jar)
    }

    /** Gives Android's answer to Identity and follows the way back. */
    fun finish(admin: URI, question: Question, answer: String): Sitting {
        val given = try { parseObject(answer) } catch (e: Trouble) { fail("refused", UNREAD, e) }
        val response = given.child("response") ?: fail("refused", UNREAD)
        fun part(from: JSONObject, name: String, must: Boolean = true) = from.text(name)?.trimEnd('=')?.takeIf { SIGNED.matches(it) } ?: if (must) fail("refused", UNREAD) else ""
        val fields = listOf("clientDataJSON" to part(response, "clientDataJSON"), "authenticatorData" to part(response, "authenticatorData"), "signature" to part(response, "signature"),
            "credentialId" to part(given, "id"), "userHandle" to part(response, "userHandle", false), "error" to "")
        val body = fields.joinToString("&") { (k, v) -> k + "=" + URLEncoder.encode(v, "UTF-8") }.toByteArray()
        val identity = question.action; val jar = question.jar
        var at = identity
        var now = ask(jar, "POST", at, FORM + ("Origin" to "https://${identity.rawAuthority}"), body)
        repeat(MOST_STEPS) {
            if (now.status == 429 || now.status >= 500) fail("network", "Your GoreeCloud does not answer right now.")
            if (now.status !in 301..303) {
                if ("/required-action" in at.path) fail("refused", "This account is not set up yet. Open Identity in a browser first.")
                fail("refused", "Identity did not accept this passkey.")
            }
            val next = away(at, now)
            if (!next.belongsTo(identity) && !next.belongsTo(admin)) fail("invalid", STRANGE)
            if (next.host == admin.host && next.path != "/signed-in") return arrived(admin, identity, next, jar)
            at = next
            now = ask(jar, "GET", at)
        }
        fail("invalid", STRANGE)
    }
    private fun arrived(admin: URI, identity: URI, at: URI, jar: Jar): Sitting = when (if (at.path == "/signed-out") at.rawFragment.orEmpty() else null) {
        null -> if (jar.has(admin.host, ADMIN_COOKIE)) Sitting(admin, identity.resolve("/"), jar) else fail("invalid", STRANGE)
        "not-allowed" -> fail("stranger", "This app is not for you.")
        "passkey", "no-passkey", "passkey-ready" -> fail("refused", "This app opens only with a passkey.")
        "unfinished" -> fail("refused", "Sign-in did not finish. Start again.")
        else -> fail("network", "Your GoreeCloud does not answer right now.")
    }

    /** Ends this sign-in at the admin server and at Identity. Nothing depends on it: without this, it ends by itself. */
    fun leave(sitting: Sitting) {
        try {
            val said = ask(sitting.jar, "POST", sitting.admin.resolve("/api/leave"), own(sitting.admin), "{}".toByteArray())
            val to = URI(parse(said).text("to") ?: return)
            if (!to.belongsTo(sitting.identity)) return
            val page = ask(sitting.jar, "GET", to)
            if (page.status != 200) return
            // Identity asks once more whether to sign out. The code in the page belongs to this sign-in alone.
            val text = String(page.body)
            val action = Regex("<form action=\"([^\"]{1,4096})\"").find(text)?.groupValues?.get(1)?.replace("&amp;", "&") ?: return
            val code = Regex("name=\"session_code\" value=\"([A-Za-z0-9_.-]{1,512})\"").find(text)?.groupValues?.get(1) ?: return
            val at = to.resolve(action)
            if (at.belongsTo(to)) ask(sitting.jar, "POST", at, FORM + ("Origin" to "https://${to.rawAuthority}"), "session_code=$code&confirmLogout=yes".toByteArray())
        } catch (_: Trouble) { } catch (_: java.net.URISyntaxException) { } catch (_: IllegalArgumentException) { }
    }
    internal companion object {
        const val STRANGE = "Your Identity answers in a way that this app does not know. Update the app or the server."
        const val UNREAD = "The passkey gave no answer that Identity can use."
        /** The admin server takes a change only from its own page or from this app, never from another web page. */
        fun own(admin: URI) = mapOf("Accept" to "application/json", "Content-Type" to "application/json", "Origin" to "https://${admin.rawAuthority}", "Sec-Fetch-Site" to "same-origin")
    }
}

/** What an administrator can ask and do. The server checks each step again. */
internal class Desk(private val http: Http, private val sitting: Sitting) {
    private fun ask(action: String, body: JSONObject? = null): Answer {
        val at = sitting.admin.resolve("/api/$action")
        val cookies = sitting.jar.give(at.host) ?: fail("session", "Sign in again.")
        val headers = (if (body == null) mapOf("Accept" to "application/json") else Entry.own(sitting.admin)) + ("Cookie" to cookies)
        val answer = try { http.send(Ask(if (body == null) "GET" else "POST", at, headers, body?.toString()?.toByteArray())) } catch (e: IOException) { fail("network", "No connection to Identity Admin.", e) }
        sitting.jar.take(at.host, answer.cookies)
        return checked(answer)
    }
    fun everything(): JSONObject = parse(ask("everything"))
    fun person(id: String): JSONObject = parse(ask("person?id=" + URLEncoder.encode(id, "UTF-8")))
    fun act(action: String, vararg fields: Pair<String, Any>): JSONObject? = ask(action, JSONObject(mapOf(*fields))).let { if (String(it.body).trim() == "true") null else parse(it) }

    internal companion object {
        fun checked(answer: Answer): Answer {
            if (answer.status == 200) return answer
            if (answer.type?.startsWith("application/json") != true) fail(if (answer.status == 403) "away" else "network", if (answer.status == 403) "Only on your private network." else "Identity Admin does not answer right now.")
            when (parse(answer).text("error")) {
                "sign-in", "passkey" -> fail("session", "Sign in again.")
                "sign-in-again" -> fail("again", "Show once more that it is you.")
                "not-allowed" -> fail("stranger", "This app is not for you.")
                "taken" -> fail("taken", "This username or email address is taken.")
                "yourself" -> fail("said", "This is your own account. Look after it in the Identity app.")
                "last-way-in" -> fail("said", "This is the last way in. Start the account over instead.")
                "not-found", "changed" -> fail("gone", "This has changed in the meantime.")
                "request" -> fail("said", "Please check what you typed.")
                "record" -> fail("said", "Nothing was changed, because the record of changes cannot be written.")
                "half" -> fail("half", "Only a part of this worked. Look at the account, and do it again.")
                else -> fail("network", "Identity Admin does not answer right now.")
            }
        }
        private fun withKey(key: String) = mapOf("Accept" to "application/json", "Authorization" to "Bearer $key")
        /** Asks with the key that can only see whether something is new. */
        fun news(http: Http, admin: URI, key: String): JSONObject {
            val answer = try { http.send(Ask("GET", admin.resolve("/api/news"), withKey(key))) } catch (e: IOException) { fail("network", "No connection.", e) }
            return parse(checked(answer))
        }
        fun unwatch(http: Http, admin: URI, key: String) { try { http.send(Ask("POST", admin.resolve("/api/unwatch"), withKey(key) + ("Content-Type" to "application/json"), "{}".toByteArray())) } catch (_: IOException) { } catch (_: Trouble) { } }
    }
}
