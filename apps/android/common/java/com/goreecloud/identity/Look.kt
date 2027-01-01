// SPDX-License-Identifier: Apache-2.0
package com.goreecloud.identity

import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.foundation.Image
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.snap
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.LocalTextStyle
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.compositionLocalOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.scale
import androidx.compose.ui.graphics.drawscope.translate
import androidx.compose.ui.graphics.vector.PathParser
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.text.style.LineBreak
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.TextUnit
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/** The colors of the official icon, as on Identity's sign-in pages and in My account. */
internal class Shade(val ground: Color, val ink: Color, val soft: Color, val line: Color, val edge: Color, val main: Color, val onMain: Color, val glyph: Color,
    val lit: Color, val rest: Color, val good: Color, val bad: Color)
internal val Light = Shade(Color.White, Color(0xFF0C1222), Color(0xFF4B5466), Color(0xFFD9DDE4), Color(0xFF7C8597), Color(0xFF0C1222), Color.White, Color(0xFF5EF2C0),
    Color(0xFF0C1222), Color(0xFFC3CAD5), Color(0xFF0B7A5C), Color(0xFFB3261E))
internal val Dark = Shade(Color(0xFF0C1222), Color(0xFFF4F7FA), Color(0xFFAEB8C8), Color(0xFF2A3548), Color(0xFF73819A), Color(0xFF5EF2C0), Color(0xFF0C1222), Color(0xFF0C1222),
    Color(0xFF5EF2C0), Color(0xFF3B5964), Color(0xFF5EF2C0), Color(0xFFFFB4AB))
internal val LocalShade = compositionLocalOf { Light }
internal val LocalStill = compositionLocalOf { false }
internal val shade: Shade @Composable get() = LocalShade.current
@Composable internal fun shadeNow() = if (isSystemInDarkTheme()) Dark else Light

internal fun path(d: String): Path = PathParser().parsePathString(d).toPath()
private val ARCH = path("M24.5 68v-8a39.5 39.5 0 0 1 79 0v8M40 68v-8a24 24 0 0 1 48 0v8")
private val DOT = path("M59.5 68v-8a4.5 4.5 0 0 1 9 0v8z")
private val STEMS = listOf("M20 74h9v10a4.5 4.5 0 0 1-9 0z", "M35.5 74h9v30a4.5 4.5 0 0 1-9 0z", "M59.5 74h9v32a4.5 4.5 0 0 1-9 0z", "M83.5 74h9v24a4.5 4.5 0 0 1-9 0z", "M99 74h9v18a4.5 4.5 0 0 1-9 0z").map(::path)

/** The fingerprint. Its lines are lit for everything that protects the account. lines is null while all of it is dark. */
@Composable internal fun Print(lines: List<Boolean>?, width: Dp, label: String, modifier: Modifier = Modifier) {
    val s = shade; val still = LocalStill.current
    val up by animateColorAsState(if (lines == null) s.rest else s.lit, if (still) snap() else tween(500), label = "arch")
    val low = List(5) { i -> animateColorAsState(if (lines?.getOrNull(i) == true) s.lit else s.rest, if (still) snap() else tween(500, 140 * i), label = "line").value }
    Canvas(modifier.size(width, width * 100 / 96).semantics { contentDescription = label; role = Role.Image }) {
        scale(size.width / 96, size.width / 96, Offset.Zero) { translate(-16f, -14f) { print(up, low) } }
    }
}
private fun DrawScope.print(up: Color, low: List<Color>) {
    drawPath(ARCH, up, style = Stroke(9f)); drawPath(DOT, up)
    STEMS.forEachIndexed { i, stem -> drawPath(stem, low[i]) }
}
private val GLYPH = path("M24.5 80V60A39.5 39.5 0 0 1 103.5 60V88M42 102V60A22 22 0 0 1 86 60V96M64 62V104")
@Composable internal fun Glyph(color: Color, size: Dp = 24.dp) = Canvas(Modifier.size(size)) { scale(this.size.width / 100, this.size.width / 100, Offset.Zero) { translate(-14f, -14f) { drawPath(GLYPH, color, style = Stroke(10f, cap = StrokeCap.Round)) } } }
/** The app's own icon. */
@Composable internal fun Tile(size: Dp) {
    val dark = LocalShade.current === Dark
    Canvas(Modifier.size(size).clip(RoundedCornerShape(size * .24f)).background(Color(0xFF0C1222)).then(if (dark) Modifier.border(1.dp, Color(0xFF3B5964), RoundedCornerShape(size * .24f)) else Modifier)) {
        scale(this.size.width / 120, this.size.width / 120, Offset.Zero) { translate(-4f, -4f) { print(Color(0xFF5EF2C0), List(5) { Color(0xFF4A7480) }) } }
    }
}
internal enum class Sign(d: String, private val dots: Boolean = false) {
    You("M4.4 17v-4.6a7.6 7.6 0 0 1 15.2 0v5.8M8.3 20.6v-8a3.7 3.7 0 0 1 7.4 0v6.6M12 12.8v8"),
    Devices("M5.6 15.4V7.2a2 2 0 0 1 2-2h8.8a2 2 0 0 1 2 2v1M3 19h8.2M16.3 11.2h2.8a1.9 1.9 0 0 1 1.9 1.9v5.6a1.9 1.9 0 0 1-1.9 1.9h-2.8a1.9 1.9 0 0 1-1.9-1.9v-5.6a1.9 1.9 0 0 1 1.9-1.9z"),
    Door("M4 20V11.6a8 8 0 0 1 16 0V20M9.9 11.2a2.1 2.1 0 1 0 4.2 0a2.1 2.1 0 1 0-4.2 0zM8.6 20v-1.6a3.4 3 0 0 1 6.8 0V20"), Health("M3 12.5h4l2.4-6.2 4.6 12 2.6-5.8H21"),
    Gear("M4 7.5h9M18.5 7.5H20M4 16.5h1.5M11 16.5h9M13.1 7.5a2.7 2.7 0 1 0 5.4 0a2.7 2.7 0 1 0-5.4 0zM5.5 16.5a2.7 2.7 0 1 0 5.4 0a2.7 2.7 0 1 0-5.4 0z"),
    Changes("M5.4 5v3.4M5.4 12.6v6.6M10.4 6.8h8.8M10.4 13.4h8.8M10.4 18.6h5"),
    Back("M20 12H4.5M11 5l-7 7 7 7"), Next("M9 5l7 7-7 7"), Down("M5 9l7 7 7-7"), Check("M4 12.6l5.2 5.2L20 6.6"),
    Phone("M9.6 2.6h4.8a2.6 2.6 0 0 1 2.6 2.6v13.6a2.6 2.6 0 0 1-2.6 2.6H9.6A2.6 2.6 0 0 1 7 18.8V5.2a2.6 2.6 0 0 1 2.6-2.6zM10.8 18.2h2.4"),
    Computer("M5.6 5h12.8a1.7 1.7 0 0 1 1.7 1.7v7.4a1.7 1.7 0 0 1-1.7 1.7H5.6a1.7 1.7 0 0 1-1.7-1.7V6.7A1.7 1.7 0 0 1 5.6 5zM1.9 19.2h20.2");
    val shape = path(d)
}
@Composable internal fun Mark(sign: Sign, color: Color = shade.ink, size: Dp = 24.dp, width: Float = 2.3f, modifier: Modifier = Modifier) = Canvas(modifier.size(size)) {
    scale(this.size.width / 24, this.size.width / 24, Offset.Zero) { drawPath(sign.shape, color, style = Stroke(width, cap = StrokeCap.Round, join = StrokeJoin.Round)) }
}
/** Two phones: one shows a square code, the other has the print. The code is a picture only. */
@Composable internal fun TwoPhones(modifier: Modifier = Modifier) {
    val s = shade
    val code = remember {
        Path().apply {
            fun box(x: Int, y: Int, n: Int) = addPath(path("M$x ${y}h${n}v${n}h-${n}z"))
            for (y in 0 until 25) for (x in 0 until 25) if (!((x < 8 || x > 16) && y < 8 || x < 8 && y > 16) && (x * 7 + y * 13 + x * y * 3 + (x xor y) * 5) % 11 < 5) box(x, y, 1)
            for ((x, y) in listOf(0 to 0, 18 to 0, 0 to 18)) { addPath(path("M$x ${y}h7v7h-7zM${x + 1} ${y + 1}v5h5v-5z")); box(x + 2, y + 2, 3) }
        }
    }
    Canvas(modifier.size(236.dp, 150.dp).semantics { contentDescription = "Two phones. One shows a square code, the other has your print"; role = Role.Image }) {
        scale(size.width / 236, size.width / 236, Offset.Zero) {
            for (x in listOf(8f, 146f)) drawRoundRect(s.lit, Offset(x, 4f), Size(82f, 142f), androidx.compose.ui.geometry.CornerRadius(17f), Stroke(7f))
            translate(24f, 50f) { scale(2f, 2f, Offset.Zero) { drawPath(code, s.lit) } }
            for (x in listOf(106f, 118f, 130f)) drawCircle(s.rest, 4.5f, Offset(x, 75f))
            translate(155f, 41f) { scale(.5f, .5f, Offset.Zero) { print(s.lit, List(5) { s.lit }) } }
        }
    }
}

// --- Words and controls --------------------------------------------------------------------------------------------
@Composable internal fun Words(text: String, size: Int = 17, line: Int = 25, color: Color = shade.ink, weight: FontWeight = FontWeight.Normal, modifier: Modifier = Modifier, align: TextAlign? = null, under: Boolean = false, most: Int = Int.MAX_VALUE) =
    Text(text, modifier = modifier, color = color, fontSize = size.sp, fontWeight = weight, textAlign = align, lineHeight = line.sp, letterSpacing = 0.sp, maxLines = most, overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis,
        textDecoration = if (under) TextDecoration.Underline else null)
internal val Half = FontWeight.SemiBold
@Composable internal fun Title(text: String, size: Int = 38, top: Dp = 0.dp) = Text(text, modifier = Modifier.padding(top = top).semantics { heading() }, color = shade.ink, fontSize = size.sp, fontWeight = FontWeight(650), lineHeight = (size * 1.14f).sp,
    letterSpacing = (-size * .02f).sp, style = LocalTextStyle.current.copy(lineBreak = LineBreak.Heading))
@Composable internal fun Lead(text: String, top: Dp = 10.dp) = Words(text, color = shade.soft, modifier = Modifier.padding(top = top))
@Composable internal fun Heading(text: String) = Words(text, 22, 28, weight = FontWeight(650), modifier = Modifier.padding(bottom = 10.dp).semantics { heading() })
@Composable internal fun Note(text: String, top: Dp = 12.dp) = Words(text, 15, 22, shade.soft, modifier = Modifier.padding(top = top))

@Composable private fun Pressable(text: String, press: () -> Unit, modifier: Modifier, ground: Color, ink: Color, border: BorderStroke? = null, glyph: Boolean = false, height: Dp = 58.dp, enabled: Boolean = true) {
    val shape = RoundedCornerShape(18.dp)
    Row(modifier.heightIn(min = height).clip(shape).background(if (enabled) ground else ground.copy(alpha = .45f)).then(if (border != null) Modifier.border(border, shape) else Modifier)
        .clickable(enabled, role = Role.Button, onClick = press).padding(horizontal = 18.dp, vertical = 12.dp), Arrangement.spacedBy(12.dp, Alignment.CenterHorizontally), Alignment.CenterVertically) {
        if (glyph) Glyph(shade.glyph)
        Words(text, 17, 24, ink, Half, align = TextAlign.Center)
    }
}
@Composable internal fun Main(text: String, top: Dp = 0.dp, glyph: Boolean = false, enabled: Boolean = true, press: () -> Unit) = Pressable(text, press, Modifier.padding(top = top).fillMaxWidth(), shade.main, shade.onMain, glyph = glyph, enabled = enabled)
@Composable internal fun Quiet(text: String, top: Dp = 12.dp, color: Color = shade.ink, enabled: Boolean = true, press: () -> Unit) = Pressable(text, press, Modifier.padding(top = top).fillMaxWidth(), Color.Transparent, color, BorderStroke(1.5.dp, color), height = 52.dp, enabled = enabled)
@Composable internal fun Plain(text: String, top: Dp = 4.dp, enabled: Boolean = true, press: () -> Unit) = Pressable(text, press, Modifier.padding(top = top).fillMaxWidth(), Color.Transparent, shade.ink, height = 52.dp, enabled = enabled)
@Composable internal fun Small(text: String, enabled: Boolean = true, press: () -> Unit) = Pressable(text, press, Modifier, shade.main, shade.onMain, height = 48.dp, enabled = enabled)
@Composable internal fun Act(text: String, color: Color = shade.ink, enabled: Boolean = true, under: Boolean = false, label: String? = null, press: () -> Unit) =
    Box(Modifier.heightIn(min = 48.dp).clip(RoundedCornerShape(8.dp)).clickable(enabled, onClickLabel = label, role = Role.Button, onClick = press), Alignment.CenterStart) { Words(text, 16, 24, if (enabled) color else shade.edge, Half, under = under) }

@Composable internal fun Rule() = Spacer(Modifier.fillMaxWidth().height(1.dp).background(shade.line))
@Composable internal fun Rows(content: @Composable ColumnScope.() -> Unit) = Column(Modifier.fillMaxWidth()) { Rule(); content() }
/** One line of a list. With press, all of it can be pressed. */
@OptIn(ExperimentalLayoutApi::class)
@Composable internal fun Line(title: String, about: String, press: (() -> Unit)? = null, start: (@Composable () -> Unit)? = null, below: (@Composable () -> Unit)? = null, modifier: Modifier = Modifier, end: (@Composable () -> Unit)? = null) {
    Row(modifier.fillMaxWidth().then(if (press != null) Modifier.clickable(role = Role.Button, onClick = press) else Modifier).padding(vertical = 14.dp), Arrangement.spacedBy(16.dp), Alignment.CenterVertically) {
        start?.invoke()
        Column(Modifier.weight(1f)) { Words(title, 17, 25, weight = Half); if (below != null) FlowRow(horizontalArrangement = Arrangement.spacedBy(10.dp), itemVerticalAlignment = Alignment.CenterVertically) { Words(about, 15, 22, shade.soft); below() } else if (about.isNotEmpty()) Words(about, 15, 22, shade.soft) }
        end?.invoke()
        if (press != null && end == null) Mark(Sign.Next, shade.soft, 20.dp, 2f)
    }
    Rule()
}
@Composable internal fun Switch(title: String, about: String, on: Boolean, enabled: Boolean = true, turn: (Boolean) -> Unit) =
    Line(title, about, modifier = Modifier.toggleable(value = on, enabled = enabled, role = Role.Switch, onValueChange = turn)) { Knob(on) }
@Composable internal fun Knob(on: Boolean) {
    val s = shade
    Box(Modifier.size(56.dp, 34.dp).border(2.dp, if (on) s.main else s.edge, CircleShape).background(if (on) s.main else Color.Transparent, CircleShape).padding(horizontal = if (on) 5.dp else 8.dp), if (on) Alignment.CenterEnd else Alignment.CenterStart) {
        Spacer(Modifier.size(if (on) 24.dp else 18.dp).background(if (on) s.glyph else s.edge, CircleShape))
    }
}
private val RINGS = listOf("M46.7 146.7A78 78 0 1 1 193.3 146.7", "M68.6 178.7A78 78 0 0 0 171.4 178.7", "M38.6 73A94 94 0 0 1 201.4 73", "M210.4 94.1A94 94 0 0 1 157 206.3", "M83 206.3A94 94 0 0 1 29.6 94.1",
    "M65 24.7A110 110 0 0 1 175 24.7", "M203.5 48.2A110 110 0 0 1 224.7 154.5", "M15.3 154.5A110 110 0 0 1 36.5 48.2").map(::path)
/** The photo in the middle of a print. Without one, the initials stand in and the lines are dark. */
@Composable internal fun Portrait(name: String, photo: ImageBitmap?, size: Dp, modifier: Modifier = Modifier) {
    val s = shade
    Box(modifier.size(size).semantics(mergeDescendants = true) { contentDescription = if (photo != null) "Profile photo of $name" else "No photo yet. Your initials stand in"; role = Role.Image }, Alignment.Center) {
        Canvas(Modifier.fillMaxSize()) { scale(this.size.width / 240, this.size.width / 240, Offset.Zero) { for (ring in RINGS) drawPath(ring, if (photo != null) s.lit else s.rest, style = Stroke(8.5f)) } }
        Box(Modifier.clearAndSetSemantics { }) { Face(name, size * .517f, photo) }
    }
}
@Composable internal fun Face(name: String, size: Dp, photo: ImageBitmap? = null) = if (photo != null) Image(photo, null, Modifier.size(size).clip(CircleShape), contentScale = ContentScale.Crop) else Box(Modifier.size(size).background(Color(0xFF11403F), CircleShape), Alignment.Center) {
    val density = androidx.compose.ui.platform.LocalDensity.current
    Text(initials(name), color = Color.White, fontSize = with(density) { (size * .36f).toSp() }, fontWeight = FontWeight(650))
}
/** How many recovery codes are left, as small strokes. */
@Composable internal fun Codes(left: Int, all: Int) {
    val s = shade
    Canvas(Modifier.size((all * 8 - 3).dp, 10.dp)) { val d = 1.dp.toPx(); for (i in 0 until all) drawRoundRect(if (i < left) s.ink else s.rest, Offset(i * 8 * d, 0f), Size(5 * d, 10 * d), androidx.compose.ui.geometry.CornerRadius(2.5f * d)) }
}
