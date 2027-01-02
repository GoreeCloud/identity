// SPDX-License-Identifier: Apache-2.0
package com.goreecloud.identity

import android.app.Activity
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.layout.layout
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.error
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.view.WindowCompat
import com.goreecloud.identity.admin.R
import com.goreecloud.ui.material3.GoreeScreenshots

/** What only the window can do. */
internal class Doors(val askForAlerts: ((Boolean) -> Unit) -> Unit, val mail: (subject: String, text: String) -> Unit, val web: (String) -> Unit, val identity: () -> Unit, val network: () -> Unit, val copy: (String) -> Unit, val screenshots: GoreeScreenshots)

@Composable internal fun Admin(model: AdminModel, doors: Doors) = CompositionLocalProvider(LocalShade provides shadeNow()) {
    when (model.phase) {
        Phase.Setup -> Ground { SetupPages(model) { doors.askForAlerts(model::alertsChosen) } }
        Phase.Locked -> Night { Locked(model) }
        Phase.Away -> Ground { Away(model, doors) }
        Phase.NotYou -> Ground { NotYou(model, doors) }
        Phase.Inside -> Inside(model, doors)
    }
}
@Composable internal fun Ground(content: @Composable () -> Unit) = Box(Modifier.fillMaxSize().background(shade.ground)) { content() }
/** A page that is dark in both themes. The clock and the signs beside it stay readable. */
@Composable internal fun Night(content: @Composable () -> Unit) {
    val view = LocalView.current; val night = isSystemInDarkTheme()
    DisposableEffect(night) {
        val bars = (view.context as? Activity)?.window?.let { WindowCompat.getInsetsController(it, view) }
        bars?.isAppearanceLightStatusBars = false; bars?.isAppearanceLightNavigationBars = false
        onDispose { bars?.isAppearanceLightStatusBars = !night; bars?.isAppearanceLightNavigationBars = !night }
    }
    CompositionLocalProvider(LocalShade provides Dark) { Ground(content) }
}

// --- Frames --------------------------------------------------------------------------------------------------------------
@Composable internal fun Brand(model: AdminModel? = null) = Row(Modifier.fillMaxWidth().heightIn(min = 48.dp), Arrangement.spacedBy(12.dp), Alignment.CenterVertically) {
    AdminTile(36.dp); Words("Identity Admin", 17, 24, weight = Half, modifier = Modifier.weight(1f)); if (model != null) Gear(model)
}
@Composable internal fun Gear(model: AdminModel) = Box(Modifier.layout { m, c -> val p = m.measure(c); val out = 11.dp.roundToPx(); layout(p.width - out, p.height) { p.place(0, 0) } }.size(48.dp).clip(CircleShape)
    .clickable(onClickLabel = "Open settings", role = Role.Button) { model.open(Page.Settings) }.semantics { contentDescription = "Settings" }, Alignment.Center) { Mark(Sign.Gear, size = 26.dp) }
@Composable internal fun Said(model: AdminModel, top: Dp = 20.dp) {
    val text = model.problem ?: model.notice ?: return
    Column(Modifier.padding(top = top).fillMaxWidth().semantics { liveRegion = LiveRegionMode.Polite }) { Rule(); Words(text, 16, 24, if (model.problem != null) shade.bad else shade.ink, Half, Modifier.padding(vertical = 12.dp)); Rule() }
}
@Composable internal fun ColumnScope.Centered(top: Dp, content: @Composable (Modifier) -> Unit) = content(Modifier.padding(top = top).align(Alignment.CenterHorizontally))
@Composable internal fun CancelBar(cancel: () -> Unit, back: () -> Unit) = Row(Modifier.fillMaxWidth(), Arrangement.SpaceBetween, Alignment.CenterVertically) { BackBar(back = back); Act("Cancel", press = cancel) }
/** A line of which the second sentence is a warning. */
@Composable internal fun Odd(title: String, about: String) { Column(Modifier.fillMaxWidth().padding(vertical = 14.dp)) { Words(title, weight = Half); Words(about, 15, 22, shade.bad, Half) }; Rule() }
@Composable internal fun Right(text: String, bad: Boolean = false) = Words(text, 16, 24, if (bad) shade.bad else shade.good, Half)

@Composable internal fun Field(label: String, value: String, change: (String) -> Unit, modifier: Modifier = Modifier, hint: String = "", wrong: String? = null, type: KeyboardType = KeyboardType.Text, caps: KeyboardCapitalization = KeyboardCapitalization.None, last: Boolean = false, done: () -> Unit = {}) {
    val s = shade; var focused by remember { mutableStateOf(false) }
    Column(modifier.padding(top = 20.dp)) {
        Words(label, 15, 22, weight = Half, modifier = Modifier.padding(bottom = 8.dp))
        val edge = if (wrong != null) s.bad else if (focused) s.good else s.edge
        BasicTextField(value, { if (it.length <= 254) change(it.replace("\n", "")) }, Modifier.fillMaxWidth().onFocusChanged { focused = it.isFocused }.semantics { contentDescription = label; if (wrong != null) error(wrong) }, singleLine = true, textStyle = TextStyle(s.ink, 17.sp), cursorBrush = SolidColor(s.good),
            keyboardOptions = KeyboardOptions(caps, false, type, if (last) ImeAction.Done else ImeAction.Next), keyboardActions = KeyboardActions(onDone = { done() })) { inner ->
            Box(Modifier.heightIn(min = 52.dp).border(if (focused || wrong != null) 2.5.dp else 1.5.dp, edge, RoundedCornerShape(12.dp)).padding(horizontal = 16.dp, vertical = 13.dp), Alignment.CenterStart) { inner() }
        }
        (wrong ?: hint).let { if (it.isNotEmpty()) Words(it, 15, 22, if (wrong != null) s.bad else s.soft, if (wrong != null) Half else FontWeight.Normal, Modifier.padding(top = 6.dp)) }
    }
}
internal val MAY = listOf("" to "No", "user" to "Yes", "admin" to "Admin")
/** An app that not everybody may use. With very large text, the choice moves below the name. */
@OptIn(ExperimentalLayoutApi::class)
@Composable internal fun Chosen(app: Offer, pick: String, enabled: Boolean, choose: (String) -> Unit) {
    val s = shade
    FlowRow(Modifier.fillMaxWidth().padding(vertical = 14.dp), Arrangement.spacedBy(16.dp), Arrangement.spacedBy(12.dp), itemVerticalAlignment = Alignment.CenterVertically) {
        Row(Modifier.weight(1f), Arrangement.spacedBy(16.dp), Alignment.CenterVertically) { Image(painterResource(iconOf(app.name)), null, Modifier.size(44.dp)); Column { Words(app.title, weight = Half); Words(app.about, 15, 22, s.soft) } }
        Row(Modifier.border(1.5.dp, s.edge, RoundedCornerShape(15.dp)).padding(3.dp).selectableGroup().semantics { contentDescription = "May use ${app.title}" }) {
            for ((value, text) in MAY.filter { it.first != "admin" || app.canAdmin }) Box(Modifier.widthIn(min = 62.dp).heightIn(min = 48.dp).clip(RoundedCornerShape(12.dp)).background(if (pick == value) s.main else Color.Transparent)
                .selectable(pick == value, enabled, Role.RadioButton) { if (pick != value) choose(value) }.padding(horizontal = 8.dp), Alignment.Center) { Words(text, 15, 21, if (pick == value) s.onMain else s.soft, Half, align = TextAlign.Center) }
        }
    }
    Rule()
}
internal fun iconOf(name: String) = when (name) { "drive" -> R.drawable.app_drive; "notify" -> R.drawable.app_notify; "search" -> R.drawable.app_search; "goreeshield", "shield" -> R.drawable.app_goreeshield; else -> R.drawable.app_other }
