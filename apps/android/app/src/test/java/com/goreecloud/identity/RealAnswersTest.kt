// SPDX-License-Identifier: Apache-2.0
package com.goreecloud.identity

import java.net.URI
import java.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

/** What a real Identity said to deploy/rehearse.py, which acts like this app, for invented people. Keeps the invented server honest. */
class RealAnswersTest {
    private val said = JSONArray(javaClass.getResource("/real-answers.json")!!.readText()).let { all -> (0 until all.length()).map { all.getJSONObject(it) } }
    private fun one(ask: String, status: Int = 200) = said.single { it.getString("ask") == ask && it.getInt("status") == status }
    private fun answer(ask: String, status: Int = 200): Answer {
        val o = JSONObject(one(ask, status).getJSONObject("said").toString())
        o.optJSONObject("id_token")?.let { o.put("id_token", "e30." + Base64.getUrlEncoder().withoutPadding().encodeToString(it.toString().toByteArray()) + ".c2ln").put("access_token", "a-token").put("refresh_token", "renew") }
        return Answer(status, "application/json", o.toString().toByteArray())
    }
    private val claims = one("token authorization_code").getJSONObject("said").getJSONObject("id_token")
    private val now = claims.getLong("iat") * 1000 + 2000
    private val asked = mutableListOf<String>()
    private var record = true
    private val http = object : Http {
        override fun send(ask: Ask): Answer {
            val path = ask.url.path; asked += path
            return when {
                path.endsWith("openid-configuration") -> answer("discovery")
                path.endsWith("/token") -> if ("grant_type=refresh_token" in String(ask.body!!)) answer("token refresh_token") else answer("token authorization_code")
                ask.headers["Authorization"] == null -> answer("me without a token", 401)
                path.endsWith("/me") -> answer("me")
                path.endsWith("/changes") -> if (record) answer("changes") else answer("changes", 404)
                path.endsWith("/not-me") -> answer("not-me")
                else -> error(path)
            }
        }
    }
    private val signIn = SignIn(http) { now }
    private fun arrive(): Pair<Provider, Session> {
        val provider = signIn.discover(URI("https://identity.fixture.test"))
        val pending = signIn.begin(provider, Step.SignIn).second.copy(nonce = "the-nonce")
        return provider to signIn.complete(provider, pending, "$REDIRECT?code=c&state=${pending.state}&iss=https%3A%2F%2Fidentity.fixture.test%2Frealms%2Fpersonal", null).session
    }

    @Test fun signsInAndStaysSignedIn() {
        val (provider, session) = arrive()
        assertEquals(claims.getString("sub"), session.subject)
        assertEquals(session.subject, signIn.renew(provider, session).subject)
        assertTrue(provider.revoke!!.startsWith(provider.issuer))
    }
    @Test fun readsTheAccountAndTheChanges() {
        val (provider, session) = arrive()
        val door = Door(http, Tokens(signIn, provider, session, { }) { now }) { now }
        val seen = readSeen(door.look())
        assertEquals("alex", seen.me.username); assertEquals("Alex", seen.me.hello); assertTrue(seen.me.complete); assertEquals(12, seen.me.codes)
        assertEquals("new phone", seen.me.passkeys.single().name); assertTrue(seen.me.passkeys.single().added > 1_700_000_000_000)
        assertEquals(1, seen.me.places.count { it.here }); assertTrue(used(seen.me.places.first { !it.here }, now).startsWith("Used"))
        val first = seen.open.first()
        assertEquals("A passkey was added: stolen passkey", title(first)); assertEquals("Chrome on Linux", from(first))
        assertTrue(seen.changes!!.all { it.id.isNotEmpty() && it.at > 0 && short(it) != "Your account changed" })
        assertTrue(door.notMe(first.id))
        assertEquals("no", readChanges(one("not-me").getJSONObject("said")).single { it.id == first.id }.mine)
        record = false
        assertNull(readSeen(door.look()).changes)
    }
}
