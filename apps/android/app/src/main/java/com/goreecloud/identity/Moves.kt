// SPDX-License-Identifier: Apache-2.0
package com.goreecloud.identity

import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.CubicBezierEasing
import androidx.compose.animation.core.Easing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.*
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathMeasure
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.clipPath
import androidx.compose.ui.graphics.drawscope.scale
import androidx.compose.ui.graphics.drawscope.translate
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.PathParser
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay

// Identity's own movements. Each plays once and holds nothing up: the page is complete from the start.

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
private val EVEN = LinearEasing
private val CURVE = CubicBezierEasing(.45f, 0f, .3f, 1f)
private val LEAVE = CubicBezierEasing(.5f, 0f, .9f, .5f)
private val SOFT = CubicBezierEasing(.16f, 1f, .3f, 1f)
private infix fun Float.to(value: Float) = Triple(this, value, EVEN)
private infix fun Triple<Float, Float, Easing>.by(ease: Easing) = copy(third = ease)

/** A line, of which only a part shows: all of it at 0, nothing at 1 or -1. It comes and goes from its beginning. */
private class Line(d: String) {
    private val whole = PathParser().parsePathString(d).toPath()
    private val measure = PathMeasure().apply { setPath(whole, false) }
    private val part = Path()
    fun DrawScope.show(away: Float, color: Color, cap: StrokeCap = StrokeCap.Round) {
        val from = maxOf(0f, -away); val to = minOf(1f, 1f - away)
        if (from >= to) return
        if (away == 0f) return drawPath(whole, color, style = Stroke(9f, cap = cap))
        part.reset(); measure.getSegment(from * measure.length, to * measure.length, part, true)
        drawPath(part, color, style = Stroke(9f, cap = cap))
    }
}
// Every line of the print has a break between its arch and its lower part.
private val BROKEN = Path().apply { addRect(Rect(-20f, -20f, 148f, 68f)); addRect(Rect(-20f, 74f, 148f, 148f)) }
private val PRINT = listOf("M24.5 84V60A39.5 39.5 0 0 1 103.5 60V92", "M40 104V60A24 24 0 0 1 88 60V98", "M64 60V106").map(::Line)
private val LEGS = listOf(listOf("M24.5 84V60", "M103.5 92V60"), listOf("M40 104V60", "M88 98V60"), listOf("M64 106V60")).map { it.map(::Line) }
private val ARCS = listOf(listOf("M24.5 60A39.5 39.5 0 0 1 66 20.55", "M103.5 60A39.5 39.5 0 0 0 62 20.55"), listOf("M40 60A24 24 0 0 1 65.5 36.05", "M88 60A24 24 0 0 0 62.5 36.05")).map { it.map(::Line) }
private val RING = listOf("M24.54 58.2A39.5 39.5 0 0 0 66 99.45", "M103.46 58.2A39.5 39.5 0 0 1 62 99.45").map(::Line)

private val rest = Move(0f to 1f, 1.48f to 1f, 1.78f to 0f)
private val light = Move(.1f to 0f, .22f to 1f, 1.24f to 1f, 1.36f to 0f)
private val rise = Move(.1f to 52f, .22f to 50f by CubicBezierEasing(.4f, .1f, .5f, .9f), 1.24f to -44f, 1.36f to -46f)
private val legs = listOf(Move(.34f to 1.2f by CURVE, .76f to 0f, 1.72f to 0f by LEAVE, 2.08f to -1.2f), Move(.25f to 1.2f by CURVE, .73f to 0f, 1.6f to 0f by LEAVE, 2.02f to -1.2f), Move(.22f to 1.2f by CURVE, .7f to 0f, 1.54f to 0f by LEAVE, 1.96f to -1.2f))
private val arcs = listOf(Move(.73f to 1.05f by SOFT, 1.36f to 0f), Move(.7f to 1.05f by SOFT, 1.21f to 0f, 1.78f to 0f by LEAVE, 2.14f to -1.05f))
private val ring = Move(1.96f to 1.05f by CURVE, 2.68f to 0f)
private val face = Move(2.02f to 0f by CubicBezierEasing(.2f, 1.3f, .4f, 1f), 2.74f to 1f)
private val back = Move(3.6f to 0f, MEETING to 1f)
private const val MEETING = 4f
private val asleep = listOf(Move(.15f to 0f by CURVE, 1.15f to -1.2f), Move(.7f to 0f by CURVE, 1.6f to -1.2f), Move(1.3f to 0f by CURVE, 2f to -1.2f))

@Composable private fun Drawn(width: Dp, draw: DrawScope.() -> Unit) = Canvas(Modifier.size(width, width * 100 / 96)) { scale(size.width / 96, size.width / 96, Offset.Zero) { translate(-16f, -14f) { draw() } } }

/**
 * Somebody is recognized: a line of light goes up the print, its lines light up, and they close into a ring around
 * that person's picture. Then the print itself comes back and says what it always says.
 */
@Composable internal fun Meeting(name: String, photo: ImageBitmap?, width: Dp, label: String, modifier: Modifier, done: () -> Unit, print: @Composable () -> Unit) {
    val s = shade; val still = LocalStill.current; val beam = if (s === Dark) Color.White else Color(0xFF19B98A)
    // Without movement: the finished ring for a moment, then the print.
    val time = remember { Animatable(if (still) 3f else 0f) }
    LaunchedEffect(Unit) { if (still) delay(2500) else time.animateTo(MEETING, tween((MEETING * 1000).toInt(), easing = EVEN)); done() }
    DisposableEffect(Unit) { onDispose(done) }
    Box(modifier.semantics { contentDescription = label; role = Role.Image }, Alignment.TopCenter) {
        Box(Modifier.clearAndSetSemantics { }) {
            Box(Modifier.graphicsLayer { alpha = back.at(time.value) }) { print() }
            Box(Modifier.graphicsLayer { alpha = 1f - back.at(time.value) }) {
                Drawn(width) {
                    val t = time.value
                    clipPath(BROKEN) {
                        val dim = s.rest.copy(alpha = rest.at(t)); if (dim.alpha > 0f) PRINT.forEach { with(it) { show(0f, dim) } }
                        LEGS.forEachIndexed { i, lines -> lines.forEach { with(it) { show(legs[i].at(t), s.lit) } } }
                        ARCS.forEachIndexed { i, lines -> lines.forEach { with(it) { show(arcs[i].at(t), s.lit, StrokeCap.Butt) } } }
                    }
                    RING.forEach { with(it) { show(ring.at(t), s.lit, StrokeCap.Butt) } }
                    val y = 60f + rise.at(t); if (light.at(t) > 0f) drawLine(beam.copy(alpha = light.at(t)), Offset(14f, y), Offset(114f, y), 2.6f, StrokeCap.Round)
                }
                val round = width * 55 / 96
                Box(Modifier.padding(start = width * (36.5f - 16f) / 96, top = width * (32.5f - 14f) / 96).graphicsLayer { val on = face.at(time.value); alpha = on.coerceIn(0f, 1f); scaleX = .3f + .7f * on; scaleY = scaleX }) { Face(name, round, photo) }
            }
        }
    }
}

/** Somebody has signed out: the lines go to rest, from the outside in. */
@Composable internal fun Resting(width: Dp, label: String, modifier: Modifier = Modifier) {
    val s = shade; val still = LocalStill.current
    val time = remember { Animatable(if (still) 2f else 0f) }
    LaunchedEffect(Unit) { if (!still) time.animateTo(2f, tween(2000, easing = EVEN)) }
    Box(modifier.semantics { contentDescription = label; role = Role.Image }) { Drawn(width) { clipPath(BROKEN) {
        PRINT.forEach { with(it) { show(0f, s.rest) } }
        PRINT.forEachIndexed { i, line -> with(line) { show(asleep[i].at(time.value), s.lit) } }
    } } }
}
