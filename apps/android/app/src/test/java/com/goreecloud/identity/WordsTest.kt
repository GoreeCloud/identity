// SPDX-License-Identifier: Apache-2.0
package com.goreecloud.identity

import java.time.LocalDateTime
import java.time.ZoneId
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class WordsTest {
    private val zone = ZoneId.of("America/Chicago")
    private fun at(month: Int, day: Int, hour: Int, minute: Int, year: Int = 2026) = LocalDateTime.of(year, month, day, hour, minute).atZone(zone).toInstant().toEpochMilli()
    private val now = at(12, 25, 15, 31)
    private fun me(keys: Int = 2, codes: Int = 12, password: Long = 1) = Me("robin", "Robin", "Robin Morgan", "", "", List(keys) { Passkey("k$it", "Key $it", 0) }, password, codes, 12, emptyList(), emptyList())
    private fun change(kind: String, by: String = "person", about: String = "", asks: Boolean = false, new: Boolean = false, before: String = "", after: String = "") = Change("id-of-$kind", now - 360_000, kind, by, if (by == "admin") "Alex" else "", about, before, after, "Chrome on Android", new, "", asks)

    @Test fun days() {
        assertEquals("Today", dayName(at(12, 25, 0, 1), now, zone)); assertEquals("Yesterday", dayName(at(12, 24, 23, 59), now, zone))
        assertEquals("December 20", dayName(at(12, 20, 9, 0), now, zone)); assertEquals("December 20, 2025", dayName(at(12, 20, 9, 0, 2025), now, zone)); assertEquals("3:25 PM", clock(at(12, 25, 15, 25), zone))
    }
    @Test fun thePrintSaysTheSameAsOnTheWeb() {
        assertTrue(me().complete)
        assertEquals(listOf(true, false, false, true, true), me(keys = 0).lines); assertEquals(listOf(true, true, true, true, false), me(codes = 3).lines); assertEquals(listOf(true, true, true, false, false), me(codes = 0).lines)
        assertTrue("1 recovery code is left" in missing(me(codes = 1))); assertTrue("2 recovery codes are left" in missing(me(codes = 2))); assertTrue("passkey" in missing(me(keys = 0)))
    }
    @Test fun changes() {
        assertEquals("A passkey was added: Pixel", title(change("passkey-added", about = "Pixel"))); assertEquals("Drive was opened for you", title(change("app", "admin", "Drive", after = "user")))
        assertEquals("Drive was closed for you", title(change("app", "admin", "Drive", before = "user"))); assertEquals("by Alex", from(change("app", "admin"))); assertEquals("You gave up Drive", title(change("app", "person", "Drive", before = "user")))
        assertEquals("from a device that is new for you", from(change("password", new = true))); assertEquals("nobody knows from where", from(change("email", "unknown"))); assertEquals("Your account changed", title(change("something-later")))
    }
    @Test fun widgetsKeepPrivateThingsToThemselves() {
        val seen = Seen(now, me(codes = 2), listOf(change("passkey-added", about = "Pixel", asks = true)))
        for (face in listOf(Faces.print(seen, true, false, now), Faces.changes(seen, true, false, now))) for (secret in listOf("Pixel", "2", "code", "passkey", "Robin"))
            assertFalse(secret, secret in face.head + face.words + face.act.orEmpty())
        assertEquals("2 codes left", Faces.print(seen, true, true, now).head); assertEquals("A passkey was added", Faces.changes(seen, true, true, now).head); assertEquals("id-of-passkey-added", Faces.changes(seen, true, true, now).place)
    }
    @Test fun widgetsInEveryState() {
        val seen = Seen(now, me(), listOf(change("password")))
        assertEquals("In order", Faces.print(seen, true, false, now).head); assertNull(Faces.print(seen, true, false, now + 7 * 3_600_000).lines); assertEquals("Not signed in", Faces.print(null, false, true, now).head)
        assertEquals("Loading", Faces.changes(null, true, false, now).head); assertEquals("Nothing new", Faces.changes(seen, true, false, now).head); assertEquals("No record", Faces.changes(seen.copy(changes = null), true, false, now).head)
        assertEquals("No passkey", Faces.print(Seen(now, me(keys = 0), null), true, true, now).head)
    }
    @Test fun places() {
        fun place(ago: Long, vararg apps: String, here: Boolean = false) = Place("x", "Firefox on Linux", apps.toList(), now / 1000 - ago, here)
        assertEquals("Drive. Used 2 hours ago", used(place(7200, "Drive"), now)); assertEquals("Used just now", used(place(10), now)); assertEquals("Identity, Drive and Notify", used(place(0, "Identity", "Drive", "Notify", here = true), now)); assertEquals("Used 5 minutes ago", used(place(300), now))
        assertEquals("RM", initials("Robin Morgan")); assertEquals("?", initials(" . ")); assertEquals("Three", counted(3)); assertEquals("12", counted(12))
    }
}
