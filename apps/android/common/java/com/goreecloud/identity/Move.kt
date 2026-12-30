// SPDX-License-Identifier: Apache-2.0
package com.goreecloud.identity

import androidx.compose.animation.core.Easing
import androidx.compose.animation.core.LinearEasing

/** A value that changes over time: from each moment on, it goes to the next one with that moment's easing. */
internal class Move(private vararg val points: Triple<Float, Float, Easing>) {
    fun at(time: Float): Float {
        val next = points.indexOfFirst { it.first > time }
        if (next < 0) return points.last().second
        if (next == 0) return points[0].second
        val (from, a, ease) = points[next - 1]; val (to, b) = points[next]
        return a + (b - a) * ease.transform((time - from) / (to - from))
    }
}
internal val EVEN = LinearEasing
internal infix fun Float.to(value: Float) = Triple(this, value, EVEN)
internal infix fun Triple<Float, Float, Easing>.by(ease: Easing) = copy(third = ease)
