// SPDX-License-Identifier: Apache-2.0
package com.goreecloud.identity

import java.io.IOException
import java.net.URI
import java.net.URLDecoder
import java.net.URLEncoder
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import org.json.JSONArray
import org.json.JSONObject

/*
 * Sign-in in the browser of the phone: OpenID Connect authorization code flow with PKCE for a public client
 * (RFC 8252, RFC 7636). This app never sees a password, a passkey or a recovery code. The answer comes back
 * through an address only this app is registered for; another app that took it could not use it without the
 * verifier, which never leaves this app. Adapted from the Android app of GoreeCloud Drive (Apache-2.0).
 */
internal const val REDIRECT = "com.goreecloud.identity:/signed-in"
internal const val CLIENT = "identity-android"
private const val SPACE = "personal"
private const val PENDING_MILLIS = 30 * 60 * 1000L
/** Clocks of a phone and a server differ a little. */
private const val CLOCK_SECONDS = 120L

/** What Identity's own page should do on the way. */
internal enum class Step(val action: String?, val fresh: Boolean = false) {
    SignIn(null), Prove(null, true), Passkey("webauthn-register-passwordless"), Password("UPDATE_PASSWORD"), Codes("CONFIGURE_RECOVERY_AUTHN_CODES")
}
internal data class Provider(val origin: URI, val issuer: String, val authorize: String, val token: String, val revoke: String?)
/** What has to survive while the browser is open. "then" is what the person wanted before the proof. */
internal data class Pending(val origin: String, val verifier: String, val state: String, val nonce: String, val started: Long, val step: Step, val then: String) {
    fun save() = JSONObject(mapOf("origin" to origin, "verifier" to verifier, "state" to state, "nonce" to nonce, "started" to started, "step" to step.name, "then" to then)).toString()
    companion object {
        fun load(text: String): Pending? = try {
            JSONObject(text).run { Pending(getString("origin"), getString("verifier"), getString("state"), getString("nonce"), getLong("started"), Step.valueOf(getString("step")), getString("then")) }
        } catch (_: Exception) { null }
    }
}
internal data class Session(val origin: String, val subject: String, val access: String, val refresh: String, val renewAt: Long, val expiresAt: Long)
/** done: the step on Identity's page was finished, not cancelled. */
internal data class Arrival(val session: Session, val done: Boolean, val then: String)

private val random = SecureRandom()
private fun secret(): String = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(32).also(random::nextBytes))
internal fun challenge(verifier: String): String = Base64.getUrlEncoder().withoutPadding()
    .encodeToString(MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray(Charsets.US_ASCII)))
private fun encode(fields: List<Pair<String, String>>) =
    fields.joinToString("&") { (k, v) -> URLEncoder.encode(k, "UTF-8") + "=" + URLEncoder.encode(v, "UTF-8") }

internal class SignIn(private val http: Http, private val now: () -> Long = System::currentTimeMillis) {
    private fun get(url: String): Answer = try { http.send(Ask("GET", URI(url), mapOf("Accept" to "application/json"))) }
        catch (e: IOException) { fail("network", "Nothing answers at this address. Check it, and your connection.", e) }

    /** Looks whether a GoreeCloud Identity answers at this address, and how it signs people in. */
    fun discover(origin: URI): Provider {
        val nobody = "There is no GoreeCloud at this address."
        val issuer = "$origin/realms/$SPACE"
        val answer = get("$issuer/.well-known/openid-configuration")
        if (answer.status == 404) fail("invalid", nobody)
        if (answer.status != 200) fail("network", "Your GoreeCloud does not answer right now.")
        // The page of this app's own interface. A stranger's sign-in service does not have it.
        val door = get("$origin/account/api/me")
        if (door.status >= 500) fail("network", "Your GoreeCloud does not answer right now.")
        try {
            check(door.status == 401 && parse(door).text("error") == "sign-in")
            val config = parse(answer)
            val methods = config.opt("code_challenge_methods_supported") as? JSONArray
            check(config.text("issuer") == issuer && methods != null && (0 until methods.length()).any { methods.opt(it) == "S256" })
            // Every address belongs to the one that the person typed.
            fun own(name: String) = config.text(name)?.takeIf { it.startsWith("$issuer/") }
            return Provider(origin, issuer, checkNotNull(own("authorization_endpoint")), checkNotNull(own("token_endpoint")), own("revocation_endpoint"))
        } catch (e: Exception) { if ((e as? Trouble)?.code == "network") throw e; fail("invalid", nobody, e) }
    }
    fun begin(provider: Provider, step: Step, then: String = ""): Pair<String, Pending> {
        val pending = Pending(provider.origin.toString(), secret(), secret(), secret(), now(), step, then)
        val query = encode(listOfNotNull("response_type" to "code", "client_id" to CLIENT, "redirect_uri" to REDIRECT, "scope" to "openid offline_access",
            "state" to pending.state, "nonce" to pending.nonce, "code_challenge" to challenge(pending.verifier), "code_challenge_method" to "S256",
            step.action?.let { "kc_action" to it }, if (step.fresh) "prompt" to "login" else null))
        return provider.authorize + "?" + query to pending
    }
    /** "pending" must have been removed from storage before: an answer counts once. */
    fun complete(provider: Provider, pending: Pending?, answer: String, before: Session?): Arrival {
        val fields = answer.takeIf { it.startsWith("$REDIRECT?") }?.substringAfter('?')?.substringBefore('#')?.split('&')?.map {
            try { URLDecoder.decode(it.substringBefore('='), "UTF-8") to URLDecoder.decode(it.substringAfter('=', ""), "UTF-8") } catch (_: Exception) { "" to "" }
        }.orEmpty()
        fun field(name: String) = fields.filter { it.first == name }.map { it.second }.singleOrNull()
        val age = now() - (pending?.started ?: 0)
        if (pending == null || age !in 0..PENDING_MILLIS || pending.origin != provider.origin.toString() ||
            field("state")?.toByteArray()?.let { MessageDigest.isEqual(it, pending.state.toByteArray()) } != true)
            fail("refused", "This sign-in was not started here, or it took too long. Start again.")
        if (field("error") != null) fail("refused", "Sign-in did not finish. Nothing has changed.")
        // RFC 9207: the answer has to come from the one that was asked, if it says so.
        val code = field("code")
        if (code.isNullOrEmpty() || field("iss")?.let { it != provider.issuer } == true) fail("refused", "Sign-in did not finish. Nothing has changed.")
        val reply = ask(provider, listOf("grant_type" to "authorization_code", "code" to code, "redirect_uri" to REDIRECT, "code_verifier" to pending.verifier))
            ?: fail("refused", "Sign-in did not finish. Start again.")
        val session = session(provider, reply, pending.nonce, null)
        // A proof or a step is for the account that is open here, not for somebody else who uses this browser.
        if (before != null && before.subject != session.subject) { revoke(provider, session.refresh); fail("other", "The browser is signed in to another account. Sign out there first.") }
        return Arrival(session, pending.step.action == null || field("kc_action_status") == "success", pending.then)
    }
    /** "network" may be tried again. Everything else ends the session. */
    fun renew(provider: Provider, current: Session): Session {
        val reply = ask(provider, listOf("grant_type" to "refresh_token", "refresh_token" to current.refresh)) ?: fail("session", "You are signed out. Sign in again.")
        return session(provider, reply, null, current)
    }
    /** Ends the session at Identity too (RFC 7009). */
    fun revoke(provider: Provider, refresh: String): Boolean = provider.revoke != null && try {
        http.send(Ask("POST", URI(provider.revoke), FORM, encode(listOf("token" to refresh, "token_type_hint" to "refresh_token", "client_id" to CLIENT)).toByteArray())).status == 200
    } catch (_: IOException) { false } catch (_: Trouble) { false }

    private fun ask(provider: Provider, fields: List<Pair<String, String>>): JSONObject? {
        val answer = try { http.send(Ask("POST", URI(provider.token), FORM, encode(fields + ("client_id" to CLIENT)).toByteArray())) }
            catch (e: IOException) { fail("network", "Your GoreeCloud does not answer right now.", e) }
        if (answer.status == 429 || answer.status >= 500) fail("network", "Your GoreeCloud does not answer right now.")
        return if (answer.status == 200) try { parse(answer) } catch (_: Trouble) { null } else null
    }
    private fun session(provider: Provider, reply: JSONObject, nonce: String?, previous: Session?): Session {
        val refused = { fail("refused", "Sign-in did not finish. Start again.") }
        val access = reply.text("access_token")
        val seconds = reply.whole("expires_in")
        val refresh = reply.text("refresh_token") ?: previous?.refresh
        if (access == null || !Regex("[A-Za-z0-9._~+/\\-]{1,16384}={0,2}").matches(access) || reply.text("token_type")?.equals("bearer", true) != true ||
            seconds == null || seconds <= 0 || refresh == null) refused()
        val identity = reply.text("id_token")
        if (identity == null && previous == null) refused()
        val subject = identity?.let { (claims(it, provider, nonce) ?: refused()).text("sub") } ?: previous!!.subject
        // A renewed session stays with the same person.
        if (previous != null && subject != previous.subject) fail("session", "You are signed out. Sign in again.")
        val time = now()
        return Session(provider.origin.toString(), subject, access!!, refresh!!, time + (seconds!! - minOf(60, seconds / 2)) * 1000, time + seconds * 1000)
    }
    // The token came directly from Identity over TLS, which stands in for the check of its signature here
    // (OpenID Connect Core, 3.1.3.7). It only says whose account this is; the server checks the access token itself.
    private fun claims(token: String, provider: Provider, nonce: String?): JSONObject? = try {
        val parts = token.split('.')
        check(parts.size == 3)
        val c = JSONObject(String(Base64.getUrlDecoder().decode(parts[1]), Charsets.UTF_8))
        val seconds = now() / 1000
        c.takeIf {
            c.text("iss") == provider.issuer && c.opt("aud") == CLIENT && !c.text("sub").isNullOrBlank() && (c.whole("exp") ?: 0) > seconds - CLOCK_SECONDS &&
                (c.whole("iat") ?: Long.MAX_VALUE) < seconds + CLOCK_SECONDS && (nonce == null || c.text("nonce") == nonce)
        }
    } catch (_: Exception) { null }
    private companion object { val FORM = mapOf("Accept" to "application/json", "Content-Type" to "application/x-www-form-urlencoded") }
}

/** Hands out the access token of the session and renews it when it is due. */
internal class Tokens(private val signIn: SignIn, @Volatile private var provider: Provider?, first: Session,
    private val keep: (Session) -> Unit, private val now: () -> Long = System::currentTimeMillis) {
    @Volatile private var session: Session = first
    private var refused: String? = null
    @Volatile private var ended = false
    val held: Session get() = session
    fun provider(): Provider = provider ?: signIn.discover(URI(session.origin)).also { provider = it }

    @Synchronized fun current(): String {
        if (ended) fail("session", "You are signed out. Sign in again.")
        val s = session
        val time = now()
        if (time < s.renewAt && s.access.isNotEmpty() && s.access != refused) return s.access
        try {
            // Identity may accept each renewal only once, so the new one is kept before it is used.
            val next = signIn.renew(provider(), s)
            if (ended) fail("session", "You are signed out. Sign in again.")
            session = next; refused = null; keep(next)
            return next.access
        } catch (e: Trouble) {
            if (e.code == "network" && time < s.expiresAt && s.access.isNotEmpty() && s.access != refused) return s.access
            if (e.code == "invalid") fail("network", "Your GoreeCloud does not answer right now.", e)
            throw if (e.code == "network" || e.code == "session") e else Trouble("session", "You are signed out. Sign in again.", e)
        }
    }
    /** The server did not accept this token. The next one is a new one. */
    @Synchronized fun reject(token: String) { if (session.access == token) refused = token }
    /** After a proof or a step on Identity's page. */
    @Synchronized fun take(next: Session) { session = next; refused = null; keep(next) }
    /** The session is gone from the phone first, whatever happens at the server. */
    fun end(wipe: () -> Unit): Boolean { ended = true; wipe(); return try { signIn.revoke(provider(), session.refresh) } catch (_: Trouble) { false } }
}
