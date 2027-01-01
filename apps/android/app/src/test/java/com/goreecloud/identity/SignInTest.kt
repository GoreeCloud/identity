// SPDX-License-Identifier: Apache-2.0
package com.goreecloud.identity

import java.net.URI
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class SignInTest {
    private var time = 1_800_000_000_000L
    private val server = FixtureServer { time }
    private val signIn = SignIn(server) { time }
    private val origin = URI("https://identity.example.org")
    private fun trouble(code: String, what: () -> Unit) = try { what(); fail("nothing went wrong") } catch (e: Trouble) { assertEquals(code, e.code) }
    private fun begin(step: Step = Step.SignIn, then: String = "") = signIn.begin(signIn.discover(origin), step, then).also { (_, p) -> server.nonce = { p.nonce } }
    private fun back(p: Pending, more: String = "") = "$REDIRECT?code=abc&state=${p.state}$more"

    @Test fun addresses() {
        assertEquals("https://identity.example.org", serverOrigin(" Identity.Example.org/ ").toString())
        assertEquals("https://identity.example.org:8443", serverOrigin("https://identity.example.org:8443").toString())
        for (bad in listOf("", "http://identity.example.org", "identity", "https://a@identity.example.org", "https://identity.example.org/x", "https://identity.example.org?x", "identity.example.org:0", "ident ity.org", "javascript:alert(1)", "identity.example.org."))
            trouble("invalid") { serverOrigin(bad) }
    }
    @Test fun onlyAGoreeCloudIsBelieved() {
        assertEquals("https://identity.example.org/realms/personal", signIn.discover(origin).issuer)
        trouble("invalid") { signIn.discover(URI("https://www.example.com")) }
        // A sign-in service without this app's own interface.
        trouble("invalid") { SignIn({ a -> if ("/account/" in a.url.path) Answer(200, "text/html") else server.send(a) }) { time }.discover(origin) }
        // One that names addresses somewhere else, or no protection of the answer.
        for ((from, to) in listOf("https://identity.example.org/realms/personal/protocol/openid-connect/token" to "https://evil.example/token", "S256" to "plain", "\"issuer\":\"https" to "\"issuer\":\"http"))
            trouble("invalid") { SignIn({ a -> server.send(a).let { Answer(it.status, it.type, String(it.body).replace("\\/", "/").replace(from, to).toByteArray()) } }) { time }.discover(origin) }
        server.down = true
        trouble("network") { signIn.discover(origin) }
    }
    @Test fun aSignIn() {
        val (address, p) = begin()
        assertTrue(address.startsWith("https://identity.example.org/realms/personal/protocol/openid-connect/auth?") && "code_challenge_method=S256" in address && "scope=openid+offline_access" in address)
        assertTrue("code_challenge=" + challenge(p.verifier) in address && p.verifier !in address && "kc_action" !in address && "prompt" !in address)
        assertEquals("robin", signIn.complete(signIn.discover(origin), p, back(p), null).session.subject)
        assertNotEquals(p.state, begin().second.state)
        assertEquals(p, Pending.load(p.save()))
        assertEquals("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk".length, challenge(p.verifier).length)
        assertEquals("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"))
    }
    @Test fun stepsAndProofs() {
        val (codes, _) = begin(Step.Codes); val (proof, p) = begin(Step.Prove, "not-me:change-1")
        assertTrue("kc_action=CONFIGURE_RECOVERY_AUTHN_CODES" in codes && "prompt" !in codes)
        assertTrue("prompt=login" in proof && "kc_action" !in proof)
        val at = signIn.discover(origin)
        assertEquals("not-me:change-1", signIn.complete(at, p, back(p), null).then)
        val (_, step) = begin(Step.Passkey)
        assertTrue(signIn.complete(at, step, back(step, "&kc_action_status=success"), null).done)
        assertFalse(signIn.complete(at, step, back(step, "&kc_action_status=cancelled"), null).done)
    }
    @Test fun answersThatDoNotCount() {
        val at = signIn.discover(origin); val (_, p) = begin()
        for (bad in listOf("$REDIRECT?code=abc&state=other", "$REDIRECT?code=abc", "$REDIRECT?state=${p.state}", back(p, "&state=${p.state}"), back(p, "&error=access_denied"), back(p, "&iss=https%3A%2F%2Fevil.example"), "com.other.app:/signed-in?code=abc&state=${p.state}"))
            trouble("refused") { signIn.complete(at, p, bad, null) }
        trouble("refused") { signIn.complete(at, null, back(p), null) }
        server.nonce = { "another" }; trouble("refused") { signIn.complete(at, p, back(p), null) }
        server.nonce = { p.nonce }; time += 31 * 60_000; trouble("refused") { signIn.complete(at, p, back(p), null) }
        time -= 32 * 60_000; trouble("refused") { signIn.complete(at, p, back(p), null) }
    }
    @Test fun aProofByAnotherPersonEndsThere() {
        val at = signIn.discover(origin); val (_, p) = begin(Step.Prove, "not-me:x")
        trouble("other") { signIn.complete(at, p, back(p), Session(origin.toString(), "sam", "", "r", 0, 0)) }
        assertTrue(server.asked.last().endsWith("/revoke"))
    }
    @Test fun renewing() {
        val kept = mutableListOf<Session>()
        val tokens = Tokens(signIn, null, Session(origin.toString(), "robin", "", "first", 0, 0), { kept += it }) { time }
        val one = tokens.current()
        assertEquals(1, kept.size); assertEquals(one, tokens.current()); assertEquals(1, kept.size)
        time += 241_000
        server.down = true; assertEquals("still good without a line", one, tokens.current())
        server.down = false; assertNotEquals(one, tokens.current())
        val two = tokens.current(); tokens.reject(two); assertNotEquals(two, tokens.current())
        time += 400_000; server.down = true; trouble("network") { tokens.current() }
        server.down = false; tokens.end { }; trouble("session") { tokens.current() }
        // The renewal belongs to somebody else: the session is over.
        val other = Tokens(signIn, null, Session(origin.toString(), "sam", "", "x", 0, 0), { fail("kept") }) { time }
        trouble("session") { other.current() }
    }
    @Test fun theDoor() {
        val door = Door(server, Tokens(signIn, null, Session(origin.toString(), "robin", "", "r", 0, 0), { }) { time }) { time }
        val seen = readSeen(JSONObject(door.look().toString()))
        assertTrue(seen.me.complete && seen.me.passkeys.size == 2 && seen.changes!!.size == 5 && seen.open.isEmpty() && seen.at == time)
        server.record = false; assertEquals(null, readSeen(JSONObject(door.look().toString())).changes)
        trouble("again") { door.removePasskey("oneplus-key-1") }
        server.fresh = true; door.removePasskey("oneplus-key-1"); assertEquals(1, readMe(JSONObject(door.look().getJSONObject("me").toString())).passkeys.size)
        for ((status, code) in listOf(401 to "session", 403 to "again", 404 to "gone", 409 to "last", 503 to "network", 400 to "network")) { server.refuse = status; trouble(code) { door.signOut("x") } }
        server.refuse = null
        // The web server's own page, when Identity does not answer.
        val broken = Door({ a -> if ("/api/" in a.url.path) Answer(502, "text/html", "<html>".toByteArray()) else server.send(a) }, Tokens(signIn, null, Session(origin.toString(), "robin", "", "r", 0, 0), { }) { time })
        trouble("network") { broken.look() }
    }
    @Test fun brokenAnswers() {
        for (bad in listOf("", "[]", "{", "{\"a\":1}x", "{'a':1}", "{a:1}/*x*/", "{\"a\":" + "[".repeat(40) + "]".repeat(40) + "}")) trouble("invalid") { parse(Answer(200, "application/json", bad.toByteArray())) }
        assertEquals("Sam evil", clean("  Sam \u202eevil\n"))
    }
}
