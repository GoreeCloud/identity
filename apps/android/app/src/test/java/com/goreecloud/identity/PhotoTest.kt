// SPDX-License-Identifier: Apache-2.0
package com.goreecloud.identity

import java.net.URI
import org.junit.Assert.*
import org.junit.Test

class PhotoTest {
    /** The picture has to fill the frame, wherever somebody pushes it. */
    private fun fills(p: Placing) {
        val across = (if (p.turn % 2 == 0) p.width else p.height) * p.zoom / minOf(p.width, p.height); val down = (if (p.turn % 2 == 0) p.height else p.width) * p.zoom / minOf(p.width, p.height)
        assertTrue("$p", kotlin.math.abs(p.x) <= (across - 1) / 2 + 1e-4 && kotlin.math.abs(p.y) <= (down - 1) / 2 + 1e-4)
    }
    @Test fun thePictureAlwaysFillsTheFrame() {
        val wide = Placing(900, 600)
        fills(wide.moved(9f, 9f)); assertEquals(0f, wide.moved(9f, 9f).y, 1e-6f); assertEquals(.25f, wide.moved(9f, 9f).x, 1e-6f)
        for (start in listOf(wide, Placing(600, 900), Placing(700, 700))) {
            var p = start
            for ((i, move) in listOf(3f to -2f, -9f to 1f, .1f to .2f, 5f to 5f).withIndex()) { p = p.sized(1f + i).moved(move.first, move.second); fills(p); p = p.turned(); fills(p); p = p.sized(.2f); fills(p); assertEquals(1f, p.zoom, 0f) }
        }
        assertEquals(4f, wide.sized(50f).zoom, 0f)
        assertEquals(wide.moved(.1f, 0f), wide.moved(.1f, 0f).turned().turned().turned().turned())
    }
    @Test fun largePicturesAreOpenedSmaller() { assertEquals(1, sample(2048, 100)); assertEquals(2, sample(2049, 100)); assertEquals(8, sample(100, 16000)) }

    @Test fun theServerKeepsIt() {
        val server = FixtureServer(); val at = Provider(URI("https://identity.example.org"), "https://identity.example.org/realms/personal", "", "https://identity.example.org/realms/personal/protocol/openid-connect/token", null)
        val door = Door(server, Tokens(SignIn(server), at, Session("https://identity.example.org", "robin", "", "r", 0, 0), { }))
        fun me() = readSeen(door.look()).me
        assertTrue(me().photos); assertEquals(0L, me().photo)
        door.keepPhoto(byteArrayOf(1, 2, 3)); assertTrue(me().photo > 0); assertArrayEquals(byteArrayOf(1, 2, 3), door.photo())
        try { door.keepPhoto(ByteArray(600 * 1024)); fail("too large") } catch (e: Trouble) { assertEquals("picture", e.code) }
        door.removePhoto(); assertEquals(0L, me().photo)
        try { door.photo(); fail("none") } catch (e: Trouble) { assertEquals("gone", e.code) }
        // An older GoreeCloud says nothing about photos.
        assertFalse(readMe(org.json.JSONObject("""{"username":"a","ways":{}}""")).photos)
    }
}
