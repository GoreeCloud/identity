// SPDX-License-Identifier: Apache-2.0
package com.goreecloud.identity

import java.time.LocalDateTime
import java.time.ZoneId
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class OfficeTest {
    private val now = 1_798_419_000_000L // A Sunday evening in Chicago.
    private val zone = ZoneId.of("America/Chicago")
    private fun office(scene: String, at: Long = now): Office { val f = FixtureOffice(scene) { at }; val e = Entry(f); val a = java.net.URI("https://identity-admin.example.org"); return readOffice(Desk(f, e.finish(a, e.begin(a), FixtureOffice.ANSWER)).everything()) }

    @Test fun onlyAppsWithAnAdminRoleOfferAdministration() {
        val apps = office("well").apps.associateBy { it.name }
        assertTrue(apps.getValue("drive").canAdmin)
        assertTrue(apps.getValue("notify").chosen)
        assertFalse(apps.getValue("notify").canAdmin)
    }

    @Test fun whatNeedsTheAdministrator() {
        assertEquals("All is well" to "Nothing needs you.", summary(office("well")))
        assertEquals("Two things to look at" to "Robin has 3 codes left. Sam’s account changed in an unusual way.", summary(office("busy")))
        assertEquals("One thing to look at" to "Robin is paused.", summary(office("paused")))
        // The app displays the deadline in the device's time zone.
        val sunday = LocalDateTime.of(2026, 12, 27, 18, 50).atZone(ZoneId.systemDefault()).toInstant().toEpochMilli()
        val people = office("well", sunday).people
        assertEquals("1 passkey, 10 codes left", state(people[0], sunday))
        assertEquals("2 passkeys, 12 codes left", state(people[1], sunday))
        assertEquals("Not finished setting up. The first password ends on Wednesday, 6:50 PM", state(people[2], sunday))
        assertNull(people[2].state.lines); assertEquals(List(5) { true }, people[0].state.lines)
        assertEquals("Only 3 recovery codes left", office("busy").people[1].state.needs!!.first)
        assertEquals(listOf(true, true, true, true, false), office("busy").people[1].state.lines)
    }
    @Test fun changesInWords() {
        val o = office("busy"); val c = o.changes.first { it.id == "change-galaxy" }
        assertEquals("Sam has a new passkey", title(c)); assertEquals("From a device that is new for Sam", strange(c, "Sam")); assertEquals("A passkey was added: Galaxy", what(c)); assertEquals("Password and a recovery code", proof(c.how))
        assertEquals("Robin may use Drive", title(o.changes.first { it.id == "change-drive" })); assertTrue(about(o.changes.first { it.id == "change-email" }).endsWith("with a command on the server. robin@old.example.org is now robin@example.org"))
        assertEquals("on Wednesday, 7:10 PM", until(1_798_679_400_000, now, zone))
    }
    @Test fun aNewPerson() {
        val people = office("well").people
        assertEquals("casey", usernameFor("Casey", "Lee", people)); assertEquals("zoe", usernameFor(" Zoë ", "", people)); assertEquals("robin-lee", usernameFor("Robin", "Lee", people)); assertEquals("bo-lee", usernameFor("Bo", "Lee", people)); assertEquals("", usernameFor("李", "", people)); assertEquals("oneil", usernameFor("O'Neil", "", people))
        val good = Newcomer("Casey", "O'Neil", "casey", "casey@example.org"); assertEquals(emptyMap<String, String>(), wrong(good, people))
        for ((bad, field) in listOf(good.copy(first = " ") to "first", good.copy(last = "<b>") to "last", good.copy(username = "ab") to "username", good.copy(username = "robin") to "username", good.copy(username = "1ab") to "username", good.copy(email = "casey") to "email", good.copy(email = "Robin@Example.org") to "email"))
            assertEquals(setOf(field), wrong(bad, people).keys)
        val handed = Handed("Casey", "casey", "mfta-rkwe-znuh-cbyp-tqsx", "identity.example.org", 0, Handed.Why.New); assertFalse("mfta" in handed.toString())
    }
    @Test fun widgetsNameNobodyUnlessAllowed() {
        fun news(scene: String): News { val f = FixtureOffice(scene) { now }; val e = Entry(f); val a = java.net.URI("https://identity-admin.example.org"); val d = Desk(f, e.finish(a, e.begin(a), FixtureOffice.ANSWER)); return readNews(Desk.news(f, a, d.act("watch", "key" to "")!!.getString("key"))) }
        val busy = news("busy"); val well = news("well")
        assertEquals("All is well", Faces.door(well, true, false, now).head)
        Faces.door(busy, true, false, now).let { assertEquals("Something is new", it.head); assertFalse(listOf("Robin", "Sam").any { n -> n in it.head + it.words }) }
        assertEquals(Face("Two things to look at", "Robin has 3 codes left", "Look at it"), Faces.door(busy, true, true, now)); assertEquals("Look at it", Faces.small(busy, true, now).head)
        assertTrue(Faces.door(busy, false, true, now).shut); assertTrue(Faces.door(null, true, true, now).shut); assertTrue(Faces.door(busy, true, true, now + 7 * 3_600_000).head.startsWith("As of "))
        assertEquals("One is not finished", Faces.people(well)); assertEquals("One needs you", Faces.people(busy))
        assertEquals("In order", Faces.health(well, true, now).head); Faces.health(busy, true, now).let { assertEquals("One problem", it.head); assertEquals(listOf(true, true, false, true, true), it.lines) }; assertEquals("Not checked", Faces.health(well, true, now + 7 * 3_600_000).head)
    }
}
