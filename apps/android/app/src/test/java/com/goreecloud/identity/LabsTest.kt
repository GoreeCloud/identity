// SPDX-License-Identifier: Apache-2.0
package com.goreecloud.identity

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class LabsTest {
    private fun ideas(vararg ids: String) = ids.map { Idea(it, it, "", "") }
    private fun later(before: Labs, vararg ids: String) = before.copy(ideas = ideas(*ids))

    @Test fun everythingIsOffUntilSomebodyTurnsItOn() {
        val labs = Labs(ideas("a", "b"))
        assertFalse(labs.isOn("a")); assertTrue(labs.turned("a", true).isOn("a")); assertFalse(labs.turned("a", true).isOn("b")); assertFalse(labs.turned("a", true).turned("a", false).isOn("a"))
        assertFalse(labs.turned("a", true).turned("b", true).allOff().let { it.isOn("a") || it.isOn("b") })
    }
    @Test fun anUpdateNeverTurnsOneOn() {
        val on = Labs(ideas("a")).turned("a", true)
        assertFalse(later(on, "a", "new").isOn("new")); assertFalse(later(on, "new").isOn("a")); assertEquals(setOf("new"), later(on, "new").turned("new", true).on)
    }
    @Test fun theDotIsForNewOnesOnly() {
        val labs = Labs(ideas("a", "b"))
        assertEquals("Two are new", labs.about); assertEquals("Two are there to try", labs.looked().about); assertEquals("One is new", later(labs.looked(), "a", "b", "c").about)
        assertEquals(0, labs.copy(tell = false).fresh); assertEquals("Nothing to try right now", Labs(IDEAS).about)
    }
}
