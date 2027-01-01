// SPDX-License-Identifier: Apache-2.0
package com.goreecloud.identity

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.paneTitle
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.goreecloud.identity.admin.BuildConfig
import com.goreecloud.ui.material3.GoreeBehindGlass
import com.goreecloud.ui.material3.GoreeFrostedGlass
import com.goreecloud.ui.material3.GoreeSecretScreen

// --- Inside ------------------------------------------------------------------------------------------------------------------------
@Composable internal fun Inside(model: AdminModel, doors: Doors) {
    BackHandler(model.pages.isNotEmpty() || model.tab != Tab.People) { model.back() }
    val page = model.pages.lastOrNull(); val office = model.seen
    if (office == null) return Ground { Sheet { Brand(); Centered(100.dp) { Doorway(128.dp, "Loading", it, 0, false) }; if (!model.looking && !model.busy) { Said(model); Quiet("Try again", 24.dp) { model.look() } } } }
    if (page != null) return key(page) {
        when (page) {
            Page.Add -> Ground { Add(model) }
            Page.AddApps -> Ground { AddApps(model, office) }
            Page.Given -> GoreeSecretScreen(doors.screenshots) { Ground { Given(model, doors) } }
            Page.Large -> GoreeSecretScreen(doors.screenshots) { Night { Large(model) } }
            Page.Protected -> Night { Protected(model, office) }
            is Page.One -> Ground { One(model, office, page.id) }
            is Page.Over -> Ground { Over(model, page.id) }
            is Page.Change -> Ground { OneChange(model, office, page.id) }
            is Page.Protect -> Ground { Protect(model, office, page.id) }
            Page.Settings -> Ground { Settings(model, office, doors) }
            Page.Apps -> Ground { Apps(model, office) }
            Page.Runs -> Ground { Runs(model, office) }
            Page.Reports -> Ground { Reports(model, office) }
            Page.Address -> Ground { Address(model) }
            Page.Labs -> Ground { LabsPage(model.labs, "Identity Admin", office.contact, BuildConfig.VERSION_NAME, { model.labs(it) }, doors.mail, model::back) { some ->
                Doorway(if (some) 166.dp else 214.dp, "A doorway with an open place", Modifier.padding(top = 30.dp).align(Alignment.CenterHorizontally), middle = Middle.Open)
            } }
        }
    }
    Ground { GoreeFrostedGlass(model.glass) { BoxWithConstraints(Modifier.fillMaxSize()) {
        val wide = maxWidth >= 840.dp; val height = maxHeight; val split = wide && model.tab == Tab.People
        GoreeBehindGlass(Modifier.fillMaxSize()) {
            if (split) Wide(model, office) else Box(Modifier.fillMaxSize().padding(start = if (wide) 128.dp else 0.dp), Alignment.TopCenter) { key(model.tab) {
                Column(Modifier.fillMaxHeight().verticalScroll(rememberScrollState()).widthIn(max = 640.dp).heightIn(min = height).windowInsetsPadding(WindowInsets.safeDrawing).padding(start = 24.dp, end = 24.dp, top = 8.dp, bottom = if (wide) 32.dp else 116.dp).semantics { paneTitle = model.tab.label }) {
                    Brand(model); Said(model, 12.dp)
                    when (model.tab) { Tab.People -> { Summary(office); Gap(34); Heading("People"); People(model, office); Main("Add a person", 24.dp) { model.add() } }; Tab.Changes -> Changes(model, office); Tab.Health -> Checks(model, office) }
                }
            } }
        }
        Dock(Tab.entries, model.tab, { it.label }, { when (it) { Tab.People -> Sign.Door; Tab.Changes -> Sign.Changes; Tab.Health -> Sign.Health } }, { it == Tab.Changes && office.open.isNotEmpty() }, wide, split, Modifier.align(if (wide) Alignment.CenterStart else Alignment.BottomCenter), model::show)
    } } }
}
@Composable private fun Summary(office: Office) {
    val (head, words) = summary(office)
    Row(Modifier.fillMaxWidth().padding(top = 20.dp), Arrangement.spacedBy(20.dp), Alignment.CenterVertically) { Doorway(118.dp, "The doorway of your GoreeCloud"); Column(Modifier.weight(1f)) { Title(head, 30); Words(words, 16, 23, shade.soft, modifier = Modifier.padding(top = 6.dp)) } }
}
@Composable private fun People(model: AdminModel, office: Office) {
    val now = System.currentTimeMillis(); val s = shade
    val pointed = if (model.tip == 0) office.people.indexOfFirst { it.setup }.let { if (it < 0) minOf(1, office.people.size - 1) else it } else -1
    Rows { office.people.forEachIndexed { i, p ->
        Row(Modifier.fillMaxWidth().clickable(role = Role.Button) { model.open(Page.One(p.id)) }.padding(vertical = 14.dp), Arrangement.spacedBy(16.dp), Alignment.CenterVertically) {
            Print(p.state.lines, 44.dp, "Print of ${p.first}")
            Column(Modifier.weight(1f)) {
                Text(buildAnnotatedString { append(p.name); if (p.you) withStyle(SpanStyle(s.soft, fontWeight = FontWeight.Normal)) { append(" (you)") } }, color = s.ink, fontSize = 17.sp, lineHeight = 25.sp, fontWeight = Half)
                Words(state(p, now), 15, 22, if (p.state.needs != null) s.bad else s.soft, if (p.state.needs != null) Half else FontWeight.Normal)
            }
            Mark(Sign.Next, s.soft, 20.dp, 2f)
        }
        if (i == pointed) Tip(model.tip, TIPS, "Each person has a print", "It lights up while they set up their account. A dark line later on means that something is missing.", 0.dp, start = true, next = model::nextTip, stop = model::noTips) else Rule()
    } }
}
@Composable private fun Wide(model: AdminModel, office: Office) {
    val (head, words) = summary(office)
    Row(Modifier.fillMaxSize()) {
        CompositionLocalProvider(LocalShade provides Dark) {
            Column(Modifier.weight(.42f).fillMaxHeight().windowInsetsPadding(WindowInsets.statusBars).background(Dark.ground).verticalScroll(rememberScrollState()).windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Vertical + WindowInsetsSides.Start)).padding(start = 140.dp, end = 44.dp, top = 16.dp, bottom = 32.dp)) {
                Brand(); Doorway(270.dp, "The doorway of your GoreeCloud", Modifier.padding(top = 48.dp)); Title(head, 40, 40.dp); Lead(words); Main("Add a person", 30.dp) { model.add() }
            }
        }
        Column(Modifier.weight(.58f).fillMaxHeight().verticalScroll(rememberScrollState()).windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Vertical + WindowInsetsSides.End)).padding(horizontal = 52.dp).padding(top = 16.dp, bottom = 32.dp)) {
            Row(Modifier.fillMaxWidth(), Arrangement.SpaceBetween, Alignment.CenterVertically) { Title("People", 28); Gear(model) }
            Said(model, 12.dp); Gap(14); People(model, office)
            val lately = office.changes.sortedBy { it.seen != 0L }.take(3); val now = System.currentTimeMillis()
            if (lately.isNotEmpty()) { Gap(30); Heading("Lately"); Rows { for (c in lately) Line(title(c), "${dayName(c.at, now)}, ${about(c)}", press = { model.open(Page.Change(c.id)) }) } }
        }
    }
}
