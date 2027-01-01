// SPDX-License-Identifier: Apache-2.0
package com.goreecloud.identity

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.relocation.BringIntoViewRequester
import androidx.compose.foundation.relocation.bringIntoViewRequester
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.layout.layout
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.paneTitle
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.goreecloud.ui.material3.GoreeAccent
import com.goreecloud.ui.material3.GoreeCloudExpressiveTheme
import com.goreecloud.ui.material3.GoreeCloudTheme
import com.goreecloud.ui.material3.GoreeGlassDensity
import com.goreecloud.ui.material3.GoreeGlassSurface

// What the pages of both apps are made of.

/** A page that fills the phone and scrolls when the words need more room. */
@Composable internal fun Sheet(bottom: Dp = 24.dp, content: @Composable ColumnScope.() -> Unit) = BoxWithConstraints(Modifier.fillMaxSize().safeDrawingPadding(), Alignment.TopCenter) {
    val height = maxHeight
    Column(Modifier.fillMaxHeight().verticalScroll(rememberScrollState()).widthIn(max = 560.dp).heightIn(min = height).padding(start = 24.dp, end = 24.dp, top = 8.dp, bottom = bottom), content = content)
}
@Composable internal fun ColumnScope.Push() = Spacer(Modifier.weight(1f).heightIn(min = 24.dp))
@Composable internal fun Gap(n: Int) = Spacer(Modifier.height(n.dp))
@Composable internal fun BackBar(title: String = "", back: () -> Unit) = Row(Modifier.heightIn(min = 48.dp), verticalAlignment = Alignment.CenterVertically) {
    Box(Modifier.layout { m, c -> val p = m.measure(c); layout(p.width - 14.dp.roundToPx(), p.height) { p.place(-14.dp.roundToPx(), 0) } }.size(48.dp).clip(CircleShape).clickable(onClickLabel = "Go back", role = Role.Button, onClick = back).semantics { contentDescription = "Back" }, Alignment.Center) { Mark(Sign.Back) }
    Words(title, 17, 24, weight = Half)
}
@Composable internal fun Hops(vararg texts: String) = Rows {
    texts.forEachIndexed { i, t -> Row(Modifier.padding(vertical = 14.dp), Arrangement.spacedBy(16.dp)) { Words("${i + 1}", weight = FontWeight(650), color = shade.good, modifier = Modifier.width(18.dp)); Words(t) }; Rule() }
}
@Composable internal fun Part(title: String, content: @Composable ColumnScope.() -> Unit) { Gap(38); Heading(title); Rows(content) }
@Composable internal fun Help(title: String, text: String) {
    var open by remember { mutableStateOf(false) }
    Line(title, if (open) text else "", press = { open = !open }) { Mark(if (open) Sign.Down else Sign.Next, shade.soft, 20.dp, 2f) }
}

@Composable internal fun <T> Dock(places: List<T>, at: T, label: (T) -> String, sign: (T) -> Sign, news: (T) -> Boolean, wide: Boolean, night: Boolean, modifier: Modifier, show: (T) -> Unit) {
    val s = if (night) Dark else shade
    val item: @Composable (T, Modifier) -> Unit = { tab, size ->
        val on = at == tab; val some = news(tab)
        Column(size.clip(RoundedCornerShape(30.dp)).background(if (on) s.main else Color.Transparent).selectable(on, role = Role.Tab) { show(tab) }.semantics { if (some) contentDescription = "${label(tab)}, something is new" }.padding(vertical = 6.dp),
            Arrangement.spacedBy(1.dp, Alignment.CenterVertically), Alignment.CenterHorizontally) {
            Box { Mark(sign(tab), if (on) s.glyph else s.ink, 26.dp)
                if (some && !on) Spacer(Modifier.align(Alignment.TopEnd).offset(6.dp, (-2).dp).size(10.dp).background(s.good, CircleShape)) }
            Words(label(tab), 14, 19, if (on) s.onMain else s.ink, Half, most = 1)
        }
    }
    val shape = RoundedCornerShape(36.dp); val tint = if (s === Dark) Color(0x991A2A48) else Color.Transparent
    // The glass takes the blue of the page. On the dark side of a wide window it is dark, too.
    GoreeCloudExpressiveTheme(accent = GoreeAccent.Neutral, darkTheme = s === Dark) { MaterialTheme(MaterialTheme.colorScheme.copy(surface = GoreeCloudTheme.colors.lensSolid, surfaceTint = if (s === Dark) Color(0xFF2F6BFF) else Color(0xFF2F5FB0))) {
    if (wide) GoreeGlassSurface(modifier.safeDrawingPadding().padding(start = 20.dp).width(88.dp), shape, GoreeGlassDensity.Bar, 0.dp) { Column(Modifier.background(tint).padding(6.dp).selectableGroup(), Arrangement.spacedBy(4.dp)) { places.forEach { item(it, Modifier.fillMaxWidth().heightIn(min = 72.dp)) } } }
    else GoreeGlassSurface(modifier.windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Horizontal + WindowInsetsSides.Bottom)).padding(start = 20.dp, end = 20.dp, bottom = 12.dp).widthIn(max = 480.dp).fillMaxWidth(), shape, GoreeGlassDensity.Bar, 0.dp) {
        Row(Modifier.background(tint).padding(6.dp).height(IntrinsicSize.Min).selectableGroup(), Arrangement.spacedBy(4.dp)) { places.forEach { item(it, Modifier.weight(1f).fillMaxHeight().heightIn(min = 60.dp)) } }
    }
    } }
}


/** A band in the page itself. Its arch, the shape of the print, reaches up to the thing that it explains. */
@Composable internal fun Tip(n: Int, of: Int, head: String, words: String, at: Dp?, start: Boolean = false, next: () -> Unit, stop: () -> Unit) {
    val last = n == of - 1; val ground = Color(0xFF11403F); val act = Color(0xFF5EF2C0)
    val near = remember { BringIntoViewRequester() }
    LaunchedEffect(Unit) { if (n > 0) near.bringIntoView() }
    Column(Modifier.bringIntoViewRequester(near).layout { m, c -> val more = 24.dp.roundToPx(); val p = m.measure(c.copy(minWidth = c.maxWidth + 2 * more, maxWidth = c.maxWidth + 2 * more)); layout(p.width - 2 * more, p.height) { p.place(-more, 0) } }.semantics { paneTitle = "Tip ${n + 1} of $of" }) {
        Canvas(Modifier.fillMaxWidth().height(0.dp)) {
            val d = 1.dp.toPx(); val x = if (at == null) size.width / 2 else if (start) at.toPx() + 22 * d else size.width - at.toPx() - 22 * d
            drawArc(ground, 180f, 180f, true, Offset(x - 22 * d, -19 * d), Size(44 * d, 38 * d)); drawArc(act, 180f, 180f, false, Offset(x - 11 * d, -11 * d), Size(22 * d, 22 * d), style = Stroke(4 * d, cap = StrokeCap.Butt))
        }
        Column(Modifier.fillMaxWidth().background(ground).padding(start = 24.dp, end = 24.dp, top = 20.dp, bottom = 8.dp)) {
            Words(head, 18, 26, Color.White, FontWeight(650)); Words(words, 16, 24, Color(0xFFD3E3E1), modifier = Modifier.padding(top = 2.dp))
            Row(Modifier.fillMaxWidth().padding(top = 6.dp), Arrangement.spacedBy(22.dp), Alignment.CenterVertically) {
                Act(if (last) "Done" else "Next tip", act) { next() }; if (!last) Act("No more tips", Color.White) { stop() }
                Spacer(Modifier.weight(1f)); Words("${n + 1} of $of", 15, 22, Color(0xFFD3E3E1))
            }
        }
    }
}

/** Ideas to try before they are finished. */
@Composable internal fun LabsPage(labs: Labs, app: String, contact: String, version: String, keep: (Labs) -> Unit, mail: (String, String) -> Unit, back: () -> Unit, room: @Composable ColumnScope.(Boolean) -> Unit) = Sheet {
    val some = labs.ideas.isNotEmpty()
    LaunchedEffect(Unit) { keep(labs.looked()) }
    BackBar(back = back); room(some); Title("GoreeCloud Labs", top = if (some) 28.dp else 40.dp)
    if (!some) {
        Gap(26); Words("Nothing to try right now", 22, 28, weight = FontWeight(650), modifier = Modifier.semantics { heading() }); Lead("New ideas for $app come here first, before they are finished. Each one stays off until you turn it on.", 6.dp); Gap(26)
        Rows { Switch("Tell me about new ones", "A dot in Settings, never an alert", labs.tell) { keep(labs.copy(tell = it)) } }
        return@Sheet
    }
    Lead("Try it before it is finished. Turning one off puts everything back."); Gap(22)
    Rows {
        for (idea in labs.ideas) {
            Row(Modifier.fillMaxWidth().toggleable(labs.isOn(idea.id), role = Role.Switch) { keep(labs.turned(idea.id, it)) }.padding(top = 15.dp), Arrangement.spacedBy(16.dp), Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) { Words(idea.name, 17, 25, weight = Half); Words(idea.does, 15, 22) }; Knob(labs.isOn(idea.id))
            }
            Row(Modifier.fillMaxWidth().heightIn(min = 48.dp).padding(bottom = 6.dp), Arrangement.spacedBy(16.dp), Alignment.CenterVertically) {
                Words(idea.risk, 15, 22, shade.soft, modifier = Modifier.weight(1f))
                if (contact.isNotEmpty()) Act("Tell us", shade.soft, under = true, label = "Tell us about ${idea.name}") { mail("GoreeCloud Labs: ${idea.name}", "How did it go?\n\n\n$app for Android $version, Android ${android.os.Build.VERSION.RELEASE}") }
            }
            Rule()
        }
    }
    Quiet("Turn all of them off", 22.dp) { keep(labs.allOff()) }
}
