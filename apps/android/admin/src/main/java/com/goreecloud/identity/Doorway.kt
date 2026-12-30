// SPDX-License-Identifier: Apache-2.0
package com.goreecloud.identity

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.CubicBezierEasing
import androidx.compose.animation.core.Easing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.snap
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Matrix
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.PathMeasure
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.scale
import androidx.compose.ui.graphics.drawscope.translate
import androidx.compose.ui.graphics.drawscope.withTransform
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import kotlin.math.tan

// The doorway of this app's icon: somebody in the middle, others beside, and an arch around them.

private fun figure(x: Float, y: Float, r: Float, body: String) = Path().apply { addPath(path("M${x - r} ${y}a$r $r 0 1 0 ${2 * r} 0a$r $r 0 1 0 ${-2 * r} 0z")); addPath(path(body)) }
private val MIDDLE = figure(64f, 57.5f, 10.5f, "M47.5 98V85.86A16.5 13.86 0 0 1 80.5 85.86V98A5 5 0 0 1 75.5 103H52.5A5 5 0 0 1 47.5 98z")
private val LEFT = figure(42.5f, 69.6f, 7.6f, "M30 98V91.7A12.5 10.5 0 0 1 55 91.7V98A5 5 0 0 1 50 103H35A5 5 0 0 1 30 98z")
private val RIGHT = figure(85.5f, 69.6f, 7.6f, "M73 98V91.7A12.5 10.5 0 0 1 98 91.7V98A5 5 0 0 1 93 103H78A5 5 0 0 1 73 98z")
private val ARCH = path("M23 103V62A41 41 0 0 1 105 62V103")
private val INSIDE = path("M27.5 107V62A36.5 36.5 0 0 1 100.5 62V107z")
private val LEAF_L = path("M62.7 103.5V29.53A32.5 32.5 0 0 0 31.5 62V103.5z")
private val LEAF_R = path("M65.3 103.5V29.53A32.5 32.5 0 0 1 96.5 62V103.5z")
private val HOLE = path("M62.6 71.5H65.4L66.5 79H61.5z")
private val NIGHT = Color(0xFF0C1222)
private val MINT = Color(0xFF5EF2C0)
private val ROUND = Stroke(9f, cap = StrokeCap.Round)

/** Who stands in the middle: the administrator, somebody who is still missing, or nobody because the door is closed. */
internal enum class Middle { You, Open, Shut }
internal val Shade.beside: Color get() = if (this === Dark) Color(0xFF6FA3A6) else Color(0xFF0B7A5C)
internal val Shade.you: Color get() = if (this === Dark) Color.White else NIGHT

@Composable private fun Drawn(width: Dp, label: String, modifier: Modifier, draw: DrawScope.() -> Unit) = Canvas(modifier.size(width, width * 98 / 96).semantics { contentDescription = label; role = Role.Image }) {
    scale(size.width / 96, size.width / 96, Offset.Zero) { translate(-16f, -13f) { draw() } }
}
/** steps: how many thirds of the arch are lit. */
@Composable internal fun Doorway(width: Dp, label: String, modifier: Modifier = Modifier, steps: Int = 3, beside: Boolean = true, middle: Middle = Middle.You) {
    val s = shade; val still = LocalStill.current
    val lit by animateFloatAsState(steps / 3f, if (still) snap() else tween(700), label = "arch")
    val side by animateColorAsState(if (beside) s.beside else s.rest, if (still) snap() else tween(500), label = "beside")
    val part = remember { Path() }; val measure = remember { PathMeasure().apply { setPath(ARCH, false) } }
    Drawn(width, label, modifier) {
        if (middle == Middle.Shut) { drawPath(LEAF_L, s.beside); drawPath(LEAF_R, s.beside); lock(1f, 1f) } else {
            drawPath(LEFT, side); drawPath(RIGHT, side); drawPath(MIDDLE, s.ground); drawPath(MIDDLE, s.ground, style = Stroke(8f))
            if (middle == Middle.You) drawPath(MIDDLE, s.you) else drawPath(MIDDLE, s.edge, style = Stroke(3f, cap = StrokeCap.Round, pathEffect = PathEffect.dashPathEffect(floatArrayOf(.1f, 6.1f))))
        }
        if (lit < 1f) drawPath(ARCH, s.rest, style = ROUND)
        if (lit > 0f) { part.reset(); measure.getSegment(0f, measure.length * lit, part, true); drawPath(part, s.lit, style = ROUND) }
    }
}
private fun DrawScope.lock(size: Float, hole: Float) = scale(size, size, Offset(64f, 73f)) { drawCircle(NIGHT, 11f, Offset(64f, 73f)); drawCircle(MINT, 3.4f, Offset(64f, 70.4f), alpha = hole); drawPath(HOLE, MINT, alpha = hole) }

// --- The two movements, approved for the web app and the same here ---------------------------------------------------------
private val EASE = CubicBezierEasing(.25f, .1f, .25f, 1f)
private const val LONG = 4.4f; private const val HEAD_START = .3f
/** Moments in percent of the whole movement, as in the style sheet of the web app. */
private fun moves(vararg at: Triple<Float, Float, Easing?>) = Move(*at.map { (p, v, e) -> Triple(p / 100f * LONG - HEAD_START, v, e ?: EASE) }.toTypedArray())
private fun at(percent: Float, value: Float, ease: Easing? = null) = Triple(percent, value, ease)
private val ASIDE = CubicBezierEasing(.45f, 0f, .2f, 1.15f); private val HOP = CubicBezierEasing(.3f, 0f, .5f, 1f); private val LAND = CubicBezierEasing(.5f, 0f, .7f, 1f)

private val asideL = moves(at(15.9f, 8.5f, ASIDE), at(33f, 0f)); private val asideR = moves(at(15.9f, -8.5f, ASIDE), at(33f, 0f))
private val hopL = moves(at(67f, 0f, HOP), at(71.1f, -4.2f, LAND), at(75.7f, 0f)); private val hopR = moves(at(69.8f, 0f, HOP), at(73.9f, -4.2f, LAND), at(78.4f, 0f))
private val lightIn = moves(at(13.6f, 0f), at(26.1f, 1f), at(34.1f, 1f), at(45.5f, 0f))
private val COME = CubicBezierEasing(.35f, .1f, .35f, 1f)
private val near = moves(at(26.1f, 0f, COME), at(61.8f, 1f)); private val there = moves(at(26.1f, 0f), at(30.7f, 1f))
private val stepUp = moves(at(27.3f, 0f), at(32.3f, -3.4f), at(37.3f, 0f), at(42.3f, -3.4f), at(47.7f, 0f), at(53.6f, -3f), at(60.5f, 0f))
private val sway = moves(at(27.3f, 0f), at(32.3f, -1.6f), at(37.3f, 0f), at(42.3f, 1.6f), at(47.7f, 0f), at(53.6f, -1f), at(60.5f, 0f))
private val wideIn = moves(at(60.5f, 1f), at(63.2f, 1.045f), at(68.2f, 1f)); private val lowIn = moves(at(60.5f, 1f), at(63.2f, .955f), at(68.2f, 1f))
private val halo = moves(at(39.8f, 0f), at(45.5f, 1f))
private val run = moves(at(62.5f, -.2f, CubicBezierEasing(.5f, 0f, .4f, 1f)), at(89.8f, 1.08f))

private val lightOut = moves(at(20.5f, 1f), at(50f, 0f))
private val far = moves(at(17f, 1f, CubicBezierEasing(.45f, 0f, .6f, 1f)), at(44.3f, 0f)); private val gone = moves(at(37.5f, 1f), at(44.3f, 0f))
private val stepOff = moves(at(18.2f, 0f), at(22.7f, -2.6f), at(27.3f, 0f), at(31.8f, -3f), at(36.4f, 0f))
private val SWING = CubicBezierEasing(.5f, 0f, .35f, 1f); private val KNOCK = CubicBezierEasing(.3f, 0f, .6f, 1f)
private val turn = moves(at(33f, 13f, SWING), at(53.4f, 0f, KNOCK), at(56.1f, 1.6f), at(60.5f, 0f)); private val open = moves(at(33f, 0f, SWING), at(53.4f, 1f, KNOCK), at(56.1f, .975f), at(60.5f, 1f))
private val locks = moves(at(58f, 0f, CubicBezierEasing(.2f, 1.5f, .4f, 1f)), at(67f, 1f)); private val glows = moves(at(67f, .25f), at(77.3f, 1f))
private val ring = moves(at(70.9f, 1f, CubicBezierEasing(.1f, .6f, .3f, 1f)), at(95.5f, 2.5f)); private val rings = moves(at(69.3f, 0f), at(70.9f, .75f, CubicBezierEasing(.1f, .6f, .3f, 1f)), at(95.5f, 0f))

@Composable private fun Played(moves: Boolean, done: () -> Unit, show: @Composable (() -> Float) -> Unit) {
    val still = LocalStill.current
    val time = remember { Animatable(if (moves && !still) 0f else LONG) }
    LaunchedEffect(Unit) { if (moves && !still) time.animateTo(LONG, tween(((LONG - time.value) * 1000).toInt(), easing = LinearEasing)); if (moves) done() }
    show { time.value }
}
/** Somebody new comes in, and the others make room. At the end it is the icon. */
@Composable internal fun Coming(width: Dp, label: String, modifier: Modifier, moves: Boolean, done: () -> Unit) = Played(moves, done) { now ->
    val s = shade; val glow = if (s === Dark) .2f else .38f; val spark = if (s === Dark) Color.White else MINT
    val part = remember { Path() }; val measure = remember { PathMeasure().apply { setPath(ARCH, false) } }
    Drawn(width, label, modifier) {
        val t = now()
        lightIn.at(t).let { if (it > 0f) drawPath(INSIDE, MINT, alpha = it * glow) }
        translate(asideL.at(t), hopL.at(t)) { drawPath(LEFT, s.beside) }; translate(asideR.at(t), hopR.at(t)) { drawPath(RIGHT, s.beside) }
        there.at(t).let { on ->
            if (on > 0f) walks(near.at(t), stepUp.at(t), sway.at(t), wideIn.at(t), lowIn.at(t)) {
                halo.at(t).let { if (it > 0f) { drawPath(MIDDLE, s.ground, alpha = it * on); drawPath(MIDDLE, s.ground, alpha = it * on, style = Stroke(8f)) } }
                drawPath(MIDDLE, s.you, alpha = on)
            }
        }
        drawPath(ARCH, s.lit, style = ROUND)
        if (t < .9f * LONG - HEAD_START) run.at(t).let { from -> val a = from.coerceIn(0f, 1f); val b = (from + .14f).coerceIn(0f, 1f); if (b > a) { part.reset(); measure.getSegment(a * measure.length, b * measure.length, part, true); drawPath(part, spark, style = Stroke(4f, cap = StrokeCap.Round)) } }
    }
}
/** The stranger leaves, and the doorway closes. Only the new password opens it. */
@Composable internal fun Closing(width: Dp, label: String, modifier: Modifier, moves: Boolean, done: () -> Unit) = Played(moves, done) { now ->
    val s = shade; val glow = if (s === Dark) .2f else .38f
    Drawn(width, label, modifier) {
        val t = now()
        lightOut.at(t).let { if (it > 0f) drawPath(INSIDE, MINT, alpha = it * glow) }
        gone.at(t).let { if (it > 0f) walks(far.at(t), stepOff.at(t), 0f, 1f, 1f) { drawPath(MIDDLE, s.edge, alpha = it) } }
        open.at(t).let { if (it > 0f) { leaf(31.5f, it, turn.at(t)) { drawPath(LEAF_L, s.beside) }; leaf(96.5f, it, -turn.at(t)) { drawPath(LEAF_R, s.beside) } } }
        rings.at(t).let { if (it > 0f && t < LONG) drawCircle(MINT, 10f * ring.at(t), Offset(64f, 73f), alpha = it, style = Stroke(1.6f * ring.at(t))) }
        locks.at(t).let { if (it > 0f) lock(it, glows.at(t)) }
        drawPath(ARCH, s.lit, style = ROUND)
    }
}
/** From far away, where people are small, to the threshold. */
private fun DrawScope.walks(near: Float, up: Float, sway: Float, wide: Float, low: Float, draw: DrawScope.() -> Unit) = withTransform({
    translate(0f, -15f * (1f - near)); (.3f + .7f * near).let { scale(it, it, Offset(64f, 103f)) }
    translate(0f, up); rotate(sway, Offset(64f, 103f)); scale(wide, low, Offset(64f, 103f))
}, draw)
private fun DrawScope.leaf(hinge: Float, open: Float, turn: Float, draw: DrawScope.() -> Unit) = withTransform({
    translate(hinge, 66f); transform(Matrix().apply { values[Matrix.SkewY] = tan(Math.toRadians(turn.toDouble())).toFloat() }); scale(open, 1f, Offset.Zero); translate(-hinge, -66f)
}, draw)

/** The app's own icon. */
@Composable internal fun AdminTile(size: Dp) = Canvas(Modifier.size(size).clip(RoundedCornerShape(size * .25f)).background(MINT)) {
    scale(this.size.width / 120, this.size.width / 120, Offset.Zero) { translate(-4f, -4f) {
        val side = Color(0xFF0B7A5C); drawPath(LEFT, side); drawPath(RIGHT, side); drawPath(MIDDLE, MINT, style = Stroke(8f)); drawPath(MIDDLE, NIGHT); drawPath(ARCH, NIGHT, style = ROUND)
    } }
}
