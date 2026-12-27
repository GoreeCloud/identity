// SPDX-License-Identifier: Apache-2.0
package com.goreecloud.identity

import androidx.compose.animation.core.LinearEasing
import org.junit.Assert.assertEquals
import org.junit.Test

class MovesTest {
    @Test fun aValueWaitsMovesAndStays() {
        val move = Move(Triple(1f, 10f, LinearEasing), Triple(2f, 20f, LinearEasing), Triple(4f, 0f, LinearEasing))
        assertEquals(10f, move.at(0f), 0f); assertEquals(10f, move.at(1f), 0f)
        assertEquals(15f, move.at(1.5f), .001f); assertEquals(20f, move.at(2f), .001f); assertEquals(10f, move.at(3f), .001f)
        assertEquals(0f, move.at(4f), 0f); assertEquals(0f, move.at(9f), 0f)
    }
}
