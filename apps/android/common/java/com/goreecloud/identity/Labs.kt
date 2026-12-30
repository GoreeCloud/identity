// SPDX-License-Identifier: Apache-2.0
package com.goreecloud.identity

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.size
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.clipRect
import androidx.compose.ui.graphics.drawscope.scale
import androidx.compose.ui.graphics.drawscope.translate
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.Dp

/** Something that a person can try before it is finished. "risk" says what may go wrong and what is sent to anyone.
 *  Each one stays off until the person turns it on. Nothing that makes an account less safe belongs here. */
internal data class Idea(val id: String, val name: String, val does: String, val risk: String)
/** What can be tried in this version. */
internal val IDEAS = emptyList<Idea>()

/** The person's choices about these ideas. The app keeps them on the phone, see Choices. */
internal data class Labs(val ideas: List<Idea>, val tell: Boolean = true, val known: Set<String> = emptySet(), val on: Set<String> = emptySet()) {
    private val ids = ideas.map { it.id }.toSet()
    val fresh: Int get() = if (tell) (ids - known).size else 0
    /** An idea that is gone does nothing any more. */
    fun isOn(id: String) = id in ids && id in on
    fun turned(id: String, yes: Boolean) = copy(on = (on intersect ids).let { if (yes) it + id else it - id })
    fun looked() = copy(known = ids)
    fun allOff() = copy(on = emptySet())
    val about: String get() {
        val n = if (fresh > 0) fresh else ideas.size
        return if (n == 0) "Nothing to try right now" else "${counted(n)} ${if (n == 1) "is" else "are"} ${if (fresh > 0) "new" else "there to try"}"
    }
}

/** The print has room for a new line. With ideas to try, a part of that line is there. */
@Composable internal fun Room(some: Boolean, width: Dp, modifier: Modifier = Modifier) {
    val s = shade; val spark = if (s === Dark) s.ink else s.good
    val (room, cut, part) = remember { listOf("M9 90V60A55 55 0 0 1 119 60V100", "M9 95V60A55 55 0 0 1 100 18", "M9 90V60A55 55 0 0 1 91.5 12.37").map(::path) }
    val whole = remember { listOf("M24.5 84V60A39.5 39.5 0 0 1 103.5 60V92", "M40 104V60A24 24 0 0 1 88 60V98", "M64 106V60").map(::path) }
    Canvas(modifier.size(width, width * 114 / 126).semantics { contentDescription = if (some) "A print with a new line that is half drawn" else "A print with room for a new line"; role = Role.Image }) {
        scale(size.width / 126, size.width / 126, Offset.Zero) { translate(-1f, 3f) {
            drawPath(room, s.rest, style = Stroke(7f, cap = StrokeCap.Round, pathEffect = PathEffect.dashPathEffect(floatArrayOf(.1f, 14.6f))))
            if (some) { drawPath(cut, s.ground, style = Stroke(12f)); broken { drawPath(part, s.lit, style = LINE) } }
            broken { for (one in whole) drawPath(one, s.lit, style = LINE) }
            if (some) { drawCircle(Light.glyph, 15f, Offset(91.5f, 12.37f), alpha = .33f); drawCircle(spark, 7f, Offset(91.5f, 12.37f)) }
        } }
    }
}
private val LINE = Stroke(9f, cap = StrokeCap.Round)
/** The break in every line of the print, between its arch and its lower part. */
private fun DrawScope.broken(lines: DrawScope.() -> Unit) { clipRect(-20f, -20f, 148f, 68f) { lines() }; clipRect(-20f, 74f, 148f, 148f) { lines() } }
