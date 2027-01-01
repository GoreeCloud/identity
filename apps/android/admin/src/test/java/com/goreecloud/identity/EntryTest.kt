// SPDX-License-Identifier: Apache-2.0
package com.goreecloud.identity

import java.net.URI
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class EntryTest {
    private val office = FixtureOffice("busy") { 1_798_419_000_000L }
    private val entry = Entry(office)
    private val admin = URI("https://identity-admin.example.org")
    private fun trouble(code: String, what: () -> Unit) = try { what(); fail("nothing went wrong") } catch (e: Trouble) { assertEquals(code, e.code) }
    private fun comeIn() = entry.finish(admin, entry.begin(admin), FixtureOffice.ANSWER)

    @Test fun aPasskeyOpensTheDoor() {
        val question = entry.begin(admin)
        JSONObject(question.request).run { assertEquals("identity.example.org", getString("rpId")); assertEquals("required", getString("userVerification")); assertEquals("c2l4dGVlbi1jaGFyYWN0ZXJz", getString("challenge")); assertEquals(0, getJSONArray("allowCredentials").length()) }
        val sitting = entry.finish(admin, question, FixtureOffice.ANSWER)
        assertEquals("Alex", readOffice(Desk(office, sitting).everything()).me!!.first)
        // Each cookie went only to the host that had set it.
        for (one in office.sent) one.headers["Cookie"]?.let { assertEquals(one.url.host == "identity.example.org", "AUTH_SESSION_ID" in it || "KEYCLOAK" in it) }
    }
    @Test fun theAnswerGoesNowhereElse() {
        for (change in listOf<() -> Unit>({ office.otherPage(action = "https://evil.example/realms/personal/login-actions/authenticate") }, { office.otherPage(action = "http://identity.example.org/realms/personal/login-actions/authenticate") }, { office.otherPage(action = "https://identity.example.org/realms/personal/other") },
            { office.otherPage(site = "evil.example") }, { office.otherPage(site = "example.org") }, { office.otherPage(challenge = "short") }, { office.signInPage = "<html>Something new</html>" })) { change(); trouble("invalid") { entry.begin(admin) } }
        // A server that sends people somewhere else, or through an open line.
        for (to in listOf("http://identity.example.org/realms/personal/protocol/openid-connect/auth", "https://identity-admin.example.org/realms/personal/protocol/openid-connect/auth", "https://identity.example.org/other", "javascript:alert(1)"))
            trouble("nobody") { Entry { a -> if (a.url.path == "/sign-in") Answer(303, null, byteArrayOf(), emptyList(), to) else office.send(a) }.begin(admin) }
        trouble("invalid") { Entry { a -> if (a.url.path.endsWith("/authenticate")) Answer(302, null, byteArrayOf(), emptyList(), "https://evil.example/signed-in?code=1") else office.send(a) }.let { it.finish(admin, it.begin(admin), FixtureOffice.ANSWER) } }
        assertTrue(office.asked.none { "evil" in it })
    }
    @Test fun whoDoesNotGetIn() {
        office.unknown = true; trouble("refused") { comeIn() }; office.unknown = false
        office.stranger = true; trouble("stranger") { comeIn() }; office.stranger = false
        for (bad in listOf("", "{}", "no", """{"id":"a","response":{}}""", FixtureOffice.ANSWER.replace("c2ln", "a b"))) { val q = entry.begin(admin); trouble("refused") { entry.finish(admin, q, bad) } }
        office.down = true; trouble("away") { entry.begin(admin) }; office.down = false
        trouble("away") { Entry { Answer(403, "text/html") }.begin(admin) }
        trouble("nobody") { Entry { Answer(200, "text/html") }.begin(admin) }
        trouble("network") { Entry { Answer(503, "text/html") }.begin(admin) }
    }
    @Test fun redirectsStayOnTheOriginalHttpsPorts() {
        for (to in listOf("https://identity.example.org:9443/next", "https://identity-admin.example.org:9443/signed-in")) {
            val client = Entry { a ->
                if (a.url.path.endsWith("/authenticate")) Answer(302, null, byteArrayOf(), emptyList(), to)
                else office.send(a)
            }
            trouble("invalid") { client.finish(admin, client.begin(admin), FixtureOffice.ANSWER) }
            assertTrue(office.sent.none { it.url.port == 9443 })
        }
    }

    @Test fun invalidResponsesNeverLeaveThePhone() {
        for (bad in listOf("", " ", "{bad}", "[]", "null", """{"id":}""", FixtureOffice.ANSWER + "{}")) {
            val question = entry.begin(admin)
            val count = office.sent.size
            trouble("refused") { entry.finish(admin, question, bad) }
            assertEquals(count, office.sent.size)
        }
    }

    @Test fun addingOnePersonHandsOverOneFirstPassword() {
        val desk = Desk(office, comeIn())
        fun add() = desk.act("add", "first" to "Jules", "last" to "Lee", "username" to "jules",
            "email" to "jules@example.org", "apps" to JSONObject().put("drive", "user"))
        office.fresh = false
        trouble("again") { add() }
        assertTrue(readOffice(desk.everything()).people.none { it.username == "jules" })
        office.fresh = true
        val handoff = readHanded(add(), Handed.Why.New)
        assertEquals("jules", handoff.username)
        assertEquals(FixtureOffice.WORD, handoff.word)
        assertFalse(handoff.toString().contains(handoff.word))
        trouble("taken") { add() }
        val all = desk.everything()
        assertFalse(all.toString().contains(handoff.word))
        val person = readOffice(all).people.single { it.username == "jules" }
        assertTrue(person.setup)
        assertEquals("user", person.apps["drive"])
        assertEquals(handoff.ends, person.ends)
    }

    @Test fun whatTheServerSays() {
        val desk = Desk(office, comeIn())
        office.fresh = false; trouble("again") { desk.act("add", "username" to "kim") }; office.fresh = true
        trouble("taken") { desk.act("add", "username" to "robin", "first" to "R", "last" to "M", "email" to "r@example.org", "apps" to JSONObject()) }
        assertNull(desk.act("known", "change" to "change-galaxy"))
        assertEquals(2, readPlaces(desk.person("sam-0000-00000")).size)
        for ((status, body, code) in listOf(Triple(403, """{"error":"not-allowed"}""", "stranger"), Triple(401, """{"error":"sign-in"}""", "session"), Triple(403, "<html>", "away"), Triple(502, "<html>", "network"), Triple(500, """{"error":"half"}""", "half"), Triple(404, """{"error":"not-found"}""", "gone"), Triple(503, """{"error":"record"}""", "said")))
            trouble(code) { Desk.checked(Answer(status, if (body.startsWith("<")) "text/html" else "application/json", body.toByteArray())) }
        entry.leave(comeIn())
        assertTrue(office.asked.last().endsWith("/logout/logout-confirm"))
        trouble("session") { desk.everything() }
    }
    @Test fun theKeyForNewsOnlySeesNews() {
        val desk = Desk(office, comeIn()); val key = desk.act("watch", "key" to "")!!.getString("key")
        val news = readNews(Desk.news(office, admin, key))
        assertEquals(listOf("Sam"), news.odd.map { it.first }); assertEquals(listOf("Robin"), news.open.map { it.first }); assertEquals(listOf("backup"), news.wrong)
        assertNull(office.sent.last().headers["Cookie"])
        Desk.unwatch(office, admin, key); trouble("session") { Desk.news(office, admin, key) }
    }
    @Test fun cookies() {
        val jar = Jar()
        jar.take("a", listOf("one=1; Path=/; Secure", "two=2", "bad name=3", "=4", "long=" + "x".repeat(20_000), "line=a\r\nb")); assertEquals("one=1; two=2", jar.give("a")); assertNull(jar.give("b"))
        jar.take("a", listOf("one=; Max-Age=0", "two=5; Expires=Thu, 01 Jan 1970 00:00:00 GMT")); assertNull(jar.give("a")); assertFalse(jar.has("a", "one"))
    }
}
