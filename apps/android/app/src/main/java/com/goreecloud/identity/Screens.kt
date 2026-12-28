// SPDX-License-Identifier: Apache-2.0
package com.goreecloud.identity

import androidx.core.view.WindowCompat
import androidx.compose.ui.platform.LocalView
import androidx.compose.foundation.isSystemInDarkTheme
import android.app.Activity
import androidx.compose.ui.semantics.customActions
import androidx.compose.ui.semantics.CustomAccessibilityAction
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.graphics.nativeCanvas
import androidx.compose.ui.graphics.drawscope.drawIntoCanvas
import androidx.compose.ui.graphics.PathFillType
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.material3.SliderDefaults
import androidx.compose.material3.Slider
import androidx.compose.foundation.gestures.detectTransformGestures
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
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
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.layout.layout
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.paneTitle
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.goreecloud.ui.material3.GoreeAccent
import com.goreecloud.ui.material3.GoreeBehindGlass
import com.goreecloud.ui.material3.GoreeCloudExpressiveTheme
import com.goreecloud.ui.material3.GoreeCloudTheme
import com.goreecloud.ui.material3.GoreeFrostedGlass
import com.goreecloud.ui.material3.GoreeGlassDensity
import com.goreecloud.ui.material3.GoreeGlassSurface
import com.goreecloud.ui.material3.GoreeScreenshotMode
import com.goreecloud.ui.material3.GoreeScreenshots

/** What only the window can do. */
internal class Doors(val unlock: () -> Unit, val askForAlerts: ((Boolean) -> Unit) -> Unit, val mail: (subject: String, text: String) -> Unit, val web: (String) -> Unit, val open: (Own) -> Unit, val pin: () -> Boolean, val screenshots: GoreeScreenshots, val picture: () -> Unit)

private val NONE = List(5) { false }
private val FIRST = listOf(true, false, false, false, false)
private val SECOND = listOf(true, true, true, false, false)

@Composable internal fun Identity(model: IdentityModel, doors: Doors) = CompositionLocalProvider(LocalShade provides shadeNow()) {
    Box(Modifier.fillMaxSize().background(shade.ground)) {
        when (model.phase) {
            Phase.Setup -> SetupPages(model, doors)
            Phase.Locked -> Sheet { Brand(); Middle(256.dp, null, "Your print is dark while the app is locked"); Push(); Title("Locked", 40); Lead("Your fingerprint, face or PIN lights it up."); Main("Unlock", 28.dp, true) { doors.unlock() } }
            Phase.Inside -> Inside(model, doors)
        }
    }
}

// --- Frames --------------------------------------------------------------------------------------------------------
/** A page that fills the phone and scrolls when the words need more room. */
@Composable private fun Sheet(bottom: Dp = 24.dp, content: @Composable ColumnScope.() -> Unit) = BoxWithConstraints(Modifier.fillMaxSize().safeDrawingPadding(), Alignment.TopCenter) {
    val height = maxHeight
    Column(Modifier.fillMaxHeight().verticalScroll(rememberScrollState()).widthIn(max = 560.dp).heightIn(min = height).padding(start = 24.dp, end = 24.dp, top = 8.dp, bottom = bottom), content = content)
}
@Composable private fun ColumnScope.Push() = Spacer(Modifier.weight(1f).heightIn(min = 24.dp))
@Composable private fun Gap(n: Int) = Spacer(Modifier.height(n.dp))
@Composable private fun ColumnScope.Middle(width: Dp, lines: List<Boolean>?, label: String, top: Dp = 48.dp) = Print(lines, width, label, Modifier.padding(top = top).align(Alignment.CenterHorizontally))
/** The print of the person who is signed in. Right after signing in, it closes around that person's picture first. */
@Composable private fun ColumnScope.Mine(model: IdentityModel, me: Me?, width: Dp, lines: List<Boolean>?, label: String, top: Dp) =
    if (model.met && me != null) Meeting(me.name.ifEmpty { me.username }, model.photo, width, label, Modifier.padding(top = top).align(Alignment.CenterHorizontally), model::greeted) { Print(lines, width, label) } else Middle(width, lines, label, top)
@Composable private fun Brand(end: @Composable () -> Unit = {}) = Row(Modifier.fillMaxWidth().heightIn(min = 48.dp), Arrangement.spacedBy(12.dp), Alignment.CenterVertically) { Tile(36.dp); Words("Identity", 17, 24, weight = Half, modifier = Modifier.weight(1f)); end() }
@Composable private fun Head(model: IdentityModel) = Brand {
    Box(Modifier.size(48.dp).clip(CircleShape).clickable(onClickLabel = "Open settings and profile", role = Role.Button) { model.open(Page.Settings) }.semantics { contentDescription = "Settings and profile" }, Alignment.Center) {
        Box(Modifier.clearAndSetSemantics { }) { Face(model.seen?.me?.let { it.name.ifEmpty { it.username } }.orEmpty(), 44.dp, model.photo) }
    }
}
@Composable private fun BackBar(title: String = "", back: () -> Unit) = Row(Modifier.heightIn(min = 48.dp), verticalAlignment = Alignment.CenterVertically) {
    Box(Modifier.layout { m, c -> val p = m.measure(c); layout(p.width - 14.dp.roundToPx(), p.height) { p.place(-14.dp.roundToPx(), 0) } }.size(48.dp).clip(CircleShape).clickable(onClickLabel = "Go back", role = Role.Button, onClick = back).semantics { contentDescription = "Back" }, Alignment.Center) { Mark(Sign.Back) }
    Words(title, 17, 24, weight = Half)
}
/** What just happened, or what went wrong. A screen reader says it by itself. */
@Composable private fun Said(model: IdentityModel, top: Dp = 20.dp) {
    val text = model.problem ?: model.notice ?: return
    Column(Modifier.padding(top = top).fillMaxWidth().semantics { liveRegion = LiveRegionMode.Polite }) { Rule(); Words(text, 16, 24, if (model.problem != null) shade.bad else shade.ink, Half, Modifier.padding(vertical = 12.dp)); Rule() }
}

// --- The first start -------------------------------------------------------------------------------------------------
@Composable private fun StepBar(model: IdentityModel, n: Int) = Row(Modifier.fillMaxWidth().heightIn(min = 48.dp), Arrangement.SpaceBetween, Alignment.CenterVertically) {
    Words("Step $n of 3", 16, 24, shade.soft, Half)
    if (model.again) Act("Leave setup") { model.leaveSetup() }
}
@Composable private fun SetupPages(model: IdentityModel, doors: Doors) {
    val back: (() -> Unit)? = when {
        model.step == Setup.ADDRESS -> ({ model.step = Setup.WELCOME }); model.step == Setup.SIGN_IN -> ({ model.step = Setup.ADDRESS }); model.step == Setup.OTHER_PHONE -> ({ model.step = Setup.SIGN_IN })
        model.again && model.step == Setup.ALERTS -> ({ model.step = Setup.SIGN_IN }); model.again && model.step == Setup.READY -> ({ model.step = Setup.ALERTS }); model.again -> model::leaveSetup; else -> null
    }
    BackHandler(back != null) { model.problem = null; back?.invoke() }
    val me = model.seen?.me
    key(model.step) {
        Sheet {
            when (model.step) {
                Setup.WELCOME -> {
                    Brand(); Middle(256.dp, NONE, "Your print. Its lower lines are still dark"); Push(); Title("One you.\nEvery app.", 46)
                    Lead("See what protects your account, where it is open and what has changed. All of it on your own GoreeCloud.", 14.dp); Main("Begin", 28.dp) { model.step = Setup.ADDRESS }
                    if (model.again) Plain("Not now") { model.leaveSetup() }
                }
                Setup.ADDRESS -> {
                    StepBar(model, 1); Title("Where is your GoreeCloud?", 36, 22.dp); Lead("The person who runs it can tell you the address.")
                    if (model.again) { Gap(24); Rows { Line(model.server, "This phone is signed in here") }; Push(); Main("Go on") { model.step = Setup.SIGN_IN } } else {
                        Address(model); Said(model); Push()
                        Main(if (model.busy) "Looking" else "Go on", 24.dp, enabled = !model.busy && model.address.isNotBlank()) { model.check() }
                    }
                    Plain("Back", enabled = !model.busy) { model.problem = null; model.step = Setup.WELCOME }
                }
                Setup.SIGN_IN -> if (model.parted && !model.again) {
                    Brand(); Resting(226.dp, "The lines of your print are at rest", Modifier.padding(top = 48.dp).align(Alignment.CenterHorizontally)); Title("You are signed out", 34, 40.dp); Lead("This app no longer opens your account."); Said(model); Push()
                    Main(if (model.busy) "One moment" else "Sign in again", 26.dp, true, !model.busy) { model.leave(Step.SignIn) }; Plain("My passkey is on another phone", enabled = !model.busy) { model.problem = null; model.step = Setup.OTHER_PHONE }
                } else {
                    StepBar(model, 2); Middle(226.dp, if (me != null) me.lines.mapIndexed { i, on -> on && i < 3 } else FIRST, "One line of your print is lit", 20.dp); Push()
                    Title("Sign in with your fingerprint, face or PIN", 34)
                    if (model.again) { Lead("You are signed in as ${me?.username}. This phone can have a passkey of its own, so that it lets you in by itself."); Main("Go on", 26.dp) { model.step = Setup.ALERTS }; Plain("Add a passkey on this phone") { model.leaveSetup(); model.leave(Step.Passkey) } } else {
                        Lead("Your browser opens for a moment. This app never sees your password or a code."); Said(model)
                        Main(if (model.busy) "One moment" else "Sign in", 26.dp, true, !model.busy) { model.leave(Step.SignIn) }; Plain("My passkey is on another phone", enabled = !model.busy) { model.problem = null; model.step = Setup.OTHER_PHONE }
                    }
                }
                Setup.OTHER_PHONE -> {
                    BackBar { model.step = Setup.SIGN_IN }; TwoPhones(Modifier.padding(top = 20.dp).align(Alignment.CenterHorizontally)); Push(); Title("Use your other phone", 36); Lead("Keep both close, with Bluetooth on."); Gap(20)
                    Hops("Press Sign in below, and choose a different phone.", "This phone shows a square code. Scan it with the other phone's camera.", "Use your fingerprint, face or PIN there.")
                    Said(model); Main(if (model.busy) "One moment" else "Sign in", 28.dp, true, !model.busy) { model.leave(Step.SignIn) }
                    Note("No passkey at all? Sign in with your password and a recovery code. Then add a passkey here.", 14.dp)
                }
                Setup.ALERTS -> {
                    StepBar(model, 3); Mine(model, me, 226.dp, SECOND, "Three lines of your print are lit", 20.dp); Push(); Title("Know when your account changes", 34)
                    Lead("A new passkey, a new password, a new device: this phone tells you, and asks if it was you. The lock screen shows no details.")
                    Main("Turn on alerts", 26.dp) { doors.askForAlerts { model.alertsChosen(it) } }; Plain("Not now") { model.alertsChosen(false) }
                }
                else -> {
                    Brand(); val lines = me?.lines ?: SECOND; Middle(256.dp, lines, if (me?.complete == true) "Every line of your print is lit" else "Some lines of your print are lit"); Push()
                    if (me?.complete != false) { Title("Everything is lit, ${me?.hello.orEmpty()}", 40); Lead("You can get in even if you lose this phone or forget your password.", 12.dp) } else { Title("You are in, ${me.hello}", 40); Lead(missing(me), 12.dp) }
                    Main("Look at my account", 28.dp) { model.finishSetup() }; Plain("Put my print on the home screen") { doors.pin(); model.finishSetup() }
                }
            }
        }
    }
}
@Composable private fun Hops(vararg texts: String) = Rows {
    texts.forEachIndexed { i, t -> Row(Modifier.padding(vertical = 14.dp), Arrangement.spacedBy(16.dp)) { Words("${i + 1}", weight = FontWeight(650), color = shade.good, modifier = Modifier.width(18.dp)); Words(t) }; Rule() }
}
@Composable private fun Address(model: IdentityModel) {
    val s = shade
    Words("Address", 15, 22, weight = Half, modifier = Modifier.padding(top = 26.dp, bottom = 8.dp))
    BasicTextField(model.address, model::typed, Modifier.fillMaxWidth().semantics { contentDescription = "Address of your GoreeCloud" }, enabled = !model.busy, singleLine = true, textStyle = TextStyle(s.ink, 17.sp), cursorBrush = SolidColor(s.good),
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri, imeAction = ImeAction.Go, autoCorrectEnabled = false), keyboardActions = KeyboardActions(onGo = { model.check() })) { inner ->
        Box(Modifier.heightIn(min = 52.dp).clip(RoundedCornerShape(12.dp)).background(s.edge).padding(1.5.dp).background(s.ground, RoundedCornerShape(10.5.dp)).padding(horizontal = 16.dp, vertical = 13.dp), Alignment.CenterStart) {
            if (model.address.isEmpty()) Words("identity.example.org", 17, 24, s.soft); inner()
        }
    }
    if (model.found == true) Row(Modifier.padding(top = 18.dp), Arrangement.spacedBy(12.dp), Alignment.CenterVertically) { Mark(Sign.Check, s.good, 22.dp, 2.8f); Words("A GoreeCloud answers here", 16, 24, s.good, Half) }
}

// --- Inside ----------------------------------------------------------------------------------------------------------
@Composable private fun Inside(model: IdentityModel, doors: Doors) {
    BackHandler(model.pages.isNotEmpty() || model.tab != Tab.You) { model.back() }
    val page = model.pages.lastOrNull()
    if (page != null) return key(page) {
        when (page) {
            Page.Settings -> Settings(model, doors)
            Page.Labs -> LabsPage(model, doors)
            Page.Lost -> Lost(model)
            Page.Place -> Place(model)
            is Page.Remove -> Remove(model, page.id)
            is Page.Question -> Question(model, page.id)
            is Page.Secured -> Secured(model, page)
        }
    }
    GoreeFrostedGlass(model.glass) {
        BoxWithConstraints(Modifier.fillMaxSize()) {
            val wide = maxWidth >= 840.dp
            val height = maxHeight
            GoreeBehindGlass(Modifier.fillMaxSize()) {
                if (wide && model.tab == Tab.You) Wide(model, doors) else Box(Modifier.fillMaxSize().padding(start = if (wide) 128.dp else 0.dp), Alignment.TopCenter) {
                    key(model.tab) {
                        Column(Modifier.fillMaxHeight().verticalScroll(rememberScrollState()).widthIn(max = 640.dp).heightIn(min = height).windowInsetsPadding(WindowInsets.safeDrawing).padding(start = 24.dp, end = 24.dp, top = 8.dp, bottom = if (wide) 32.dp else 116.dp)
                            .semantics { paneTitle = model.tab.label }) {
                            Head(model); Said(model, 12.dp)
                            when (model.tab) { Tab.You -> You(model, doors); Tab.Devices -> Devices(model); Tab.Changes -> Changes(model) }
                        }
                    }
                }
            }
            Dock(model, wide, Modifier.align(if (wide) Alignment.CenterStart else Alignment.BottomCenter))
        }
    }
}
@Composable private fun Dock(model: IdentityModel, wide: Boolean, modifier: Modifier) {
    val s = if (wide && model.tab == Tab.You) Dark else shade
    val item: @Composable (Tab, Modifier) -> Unit = { tab, size ->
        val on = model.tab == tab; val news = tab == Tab.Changes && model.seen?.open?.isNotEmpty() == true
        Column(size.clip(RoundedCornerShape(30.dp)).background(if (on) s.main else Color.Transparent).selectable(on, role = Role.Tab) { model.show(tab) }.semantics { if (news) contentDescription = "Changes, something is new" }.padding(vertical = 6.dp),
            Arrangement.spacedBy(1.dp, Alignment.CenterVertically), Alignment.CenterHorizontally) {
            Box { Mark(when (tab) { Tab.You -> Sign.You; Tab.Devices -> Sign.Devices; Tab.Changes -> Sign.Changes }, if (on) s.glyph else s.ink, 26.dp)
                if (news && !on) Spacer(Modifier.align(Alignment.TopEnd).offset(6.dp, (-2).dp).size(10.dp).background(s.good, CircleShape)) }
            Words(tab.label, 14, 19, if (on) s.onMain else s.ink, Half, most = 1)
        }
    }
    val shape = RoundedCornerShape(36.dp); val night = if (s === Dark) Color(0x991A2A48) else Color.Transparent
    // The glass takes the blue of the page. On the dark side of a wide window it is dark, too.
    GoreeCloudExpressiveTheme(accent = GoreeAccent.Neutral, darkTheme = s === Dark) { MaterialTheme(MaterialTheme.colorScheme.copy(surface = GoreeCloudTheme.colors.lensSolid, surfaceTint = if (s === Dark) Color(0xFF2F6BFF) else Color(0xFF2F5FB0))) {
    if (wide) GoreeGlassSurface(modifier.safeDrawingPadding().padding(start = 20.dp).width(88.dp), shape, GoreeGlassDensity.Bar, 0.dp) { Column(Modifier.background(night).padding(6.dp).selectableGroup(), Arrangement.spacedBy(4.dp)) { Tab.entries.forEach { item(it, Modifier.fillMaxWidth().heightIn(min = 72.dp)) } } }
    else GoreeGlassSurface(modifier.windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Horizontal + WindowInsetsSides.Bottom)).padding(start = 20.dp, end = 20.dp, bottom = 12.dp).widthIn(max = 480.dp).fillMaxWidth(), shape, GoreeGlassDensity.Bar, 0.dp) {
        Row(Modifier.background(night).padding(6.dp).height(IntrinsicSize.Min).selectableGroup(), Arrangement.spacedBy(4.dp)) { Tab.entries.forEach { item(it, Modifier.weight(1f).fillMaxHeight().heightIn(min = 60.dp)) } }
    }
    } }
}

@Composable private fun ColumnScope.Hello(model: IdentityModel, me: Me) {
    when {
        !model.online -> { Title("Not connected", top = 34.dp); Lead("This is how it was ${since(model.seen!!.at, System.currentTimeMillis())} at ${clock(model.seen!!.at)}. Changes are possible again when your GoreeCloud answers."); Quiet(if (model.looking) "Looking" else "Try again", 22.dp, enabled = !model.looking) { model.look() } }
        me.complete -> { Title("Hello, ${me.hello}", top = 34.dp); Lead("Your print is complete. You can get in even if you lose a phone or forget your password.") }
        else -> { Title("Almost there, ${me.hello}", top = 34.dp); Lead(missing(me)); if (me.passkeys.isEmpty()) Main("Add a passkey", 24.dp, true, !model.busy) { model.leave(Step.Passkey) } else if (me.codes <= 3) Main("Make new codes", 24.dp, enabled = !model.busy) { model.leave(Step.Codes) } }
    }
}
@Composable private fun Waiting(model: IdentityModel) = Column(Modifier.fillMaxWidth().padding(top = 100.dp), horizontalAlignment = Alignment.CenterHorizontally) {
    Print(null, 128.dp, "Loading"); if (!model.looking) { Lead("Your GoreeCloud does not answer right now.", 24.dp); Quiet("Try again", 20.dp) { model.look() } }
}
@Composable private fun ColumnScope.You(model: IdentityModel, doors: Doors) {
    val me = model.seen?.me ?: return Waiting(model)
    Mine(model, me, 208.dp, me.lines, if (me.complete) "Your print is complete" else "A line of your print is dark", 26.dp)
    if (model.tip == 0) { Gap(44); Tip(model, "Every line has a meaning", "The lines show your password, your passkeys and your recovery codes. If one goes dark, the words below say what is missing.", null) }
    Hello(model, me); Gap(38); Ways(model, me)
    if (me.apps.isNotEmpty()) { Gap(38); Apps(me, doors) }
}
@Composable private fun Ways(model: IdentityModel, me: Me) = Column {
    val ok = model.online && !model.busy; val now = System.currentTimeMillis()
    Heading("How you sign in")
    Rows {
        for (k in me.passkeys) Line(k.name, "Passkey, added ${since(k.added, now)}") { Act("Remove", enabled = ok, label = "Remove ${k.name}") { model.open(Page.Remove(k.id)) } }
        Line("Password", if (me.password > 0) "Changed ${since(me.password, now)}" else "None") { Act("Change", enabled = ok, label = "Change password") { model.leave(Step.Password) } }
        Line("Recovery codes", "${me.codes} of ${me.allCodes} left", below = { Codes(me.codes, me.allCodes) }) { if (me.codes > 3) Act("Make new", enabled = ok, label = "Make new recovery codes") { model.leave(Step.Codes) } }
    }
    if (me.codes in 1..3) Words("Only ${me.codes} ${if (me.codes == 1) "code is" else "codes are"} left. Make new ones before you run out.", 16, 24, shade.bad, Half, Modifier.padding(top = 14.dp))
    if (me.codes == 0) Words("No codes are left. Make new ones.", 16, 24, shade.bad, Half, Modifier.padding(top = 14.dp))
    if (me.passkeys.isNotEmpty()) Act("Add a passkey on this phone", enabled = ok, under = true) { model.leave(Step.Passkey) }
}
@OptIn(ExperimentalLayoutApi::class)
@Composable private fun Apps(me: Me, doors: Doors) = Column {
    Heading("Your apps")
    FlowRow(Modifier.fillMaxWidth(), Arrangement.spacedBy(8.dp), Arrangement.spacedBy(12.dp), maxItemsInEachRow = 3) {
        for (app in me.apps) Column(Modifier.weight(1f).clip(RoundedCornerShape(16.dp)).clickable(onClickLabel = "Open", role = Role.Button) { doors.open(app) }.padding(vertical = 8.dp), Arrangement.spacedBy(8.dp), Alignment.CenterHorizontally) {
            Image(painterResource(iconOf(app.icon)), null, Modifier.size(60.dp)); Words(app.title.removePrefix("GoreeCloud "), 15, 21, weight = Half, align = TextAlign.Center)
        }
        repeat((3 - me.apps.size % 3) % 3) { Spacer(Modifier.weight(1f)) }
    }
}
@Composable private fun Wide(model: IdentityModel, doors: Doors) {
    val me = model.seen?.me
    Row(Modifier.fillMaxSize()) {
        CompositionLocalProvider(LocalShade provides Dark) {
            // Android has one color for the clock and the signs beside it, so the dark side starts below them.
            Column(Modifier.weight(.46f).fillMaxHeight().windowInsetsPadding(WindowInsets.statusBars).background(Dark.ground).verticalScroll(rememberScrollState()).windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Vertical + WindowInsetsSides.Start)).padding(start = 140.dp, end = 40.dp, top = 16.dp, bottom = 32.dp)) {
                Brand(); if (me != null) { Mine(model, me, 280.dp, me.lines, if (me.complete) "Your print is complete" else "A line of your print is dark", 44.dp); Hello(model, me) } else Waiting(model)
                if (me != null && model.tip == 0) { Gap(36); Tip(model, "Every line has a meaning", "The lines show your password, your passkeys and your recovery codes. If one goes dark, the words say what is missing.", null) }
            }
        }
        Column(Modifier.weight(.54f).fillMaxHeight().verticalScroll(rememberScrollState()).windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Vertical + WindowInsetsSides.End)).padding(start = 48.dp, end = 48.dp, top = 16.dp, bottom = 32.dp)) {
            Row(Modifier.fillMaxWidth(), Arrangement.End) { Box(Modifier.size(48.dp).clip(CircleShape).clickable(role = Role.Button) { model.open(Page.Settings) }.semantics { contentDescription = "Settings and profile" }) { Box(Modifier.clearAndSetSemantics { }) { Face(me?.name.orEmpty(), 44.dp, model.photo) } } }
            Said(model); Gap(14); if (me != null) { Ways(model, me); if (me.apps.isNotEmpty()) { Gap(38); Apps(me, doors) } }
        }
    }
}

@Composable private fun ColumnScope.Devices(model: IdentityModel) {
    val me = model.seen?.me ?: return Waiting(model)
    val now = System.currentTimeMillis(); val ok = model.online && !model.busy; val n = me.places.size; val others = me.places.filter { !it.here }
    Title(if (n <= 1) "Only this phone is signed in" else "${counted(n)} devices are signed in", top = 26.dp); Gap(28)
    Rows {
        me.places.forEachIndexed { i, p ->
            Line(if (p.here) "This phone" else p.title, used(p, now), start = { Mark(if (p.here || listOf("Android", "iPhone", "iPad").any { it in p.title }) Sign.Phone else Sign.Computer, size = 34.dp, width = 1.6f) }) {
                if (p.here) Words("Now", 16, 24, shade.good, Half) else Act("Sign out", enabled = ok, label = "Sign out ${p.title}") { model.signOut(p) }
            }
            if (model.tip == 1 && i == minOf(1, n - 1)) Tip(model, "Something you do not know?", if (others.isEmpty()) "Everything that is signed in shows up here. If you do not know one, sign it out and change your password." else "Sign it out here and change your password. Then tell the person who runs your GoreeCloud.", 44.dp)
        }
    }
    if (others.isNotEmpty()) { Gap(8); Act("Sign out everywhere else", enabled = ok, under = true) { model.signOutOthers() } }
    Push(); Quiet("I lost a device", 0.dp, enabled = ok) { model.open(Page.Lost) }; Gap(8)
}

/** A change is a line, like a line of the print. It is dark until the person says that it was their own. */
@Composable private fun Moment(change: Change, open: (() -> Unit)?, body: (@Composable () -> Unit)? = null) {
    val s = shade
    Row(Modifier.fillMaxWidth().height(IntrinsicSize.Min).padding(bottom = 7.dp), Arrangement.spacedBy(20.dp)) {
        Spacer(Modifier.width(9.dp).fillMaxHeight().background(if (change.asks) s.rest else if (change.mine == "no") s.bad else s.lit, RoundedCornerShape(5.dp)))
        Column(Modifier.weight(1f).then(if (open != null) Modifier.clickable(onClickLabel = "See more", onClick = open) else Modifier).padding(top = 8.dp, bottom = if (body != null) 12.dp else 14.dp)) {
            Words(title(change), 17, 25, weight = Half); Words("${clock(change.at)}, ${from(change)}", 15, 22, s.soft)
            if (change.mine == "no") Words("You said that this was somebody else", 15, 22, s.bad, Half)
            body?.invoke()
        }
    }
}
@Composable private fun Answers(model: IdentityModel, id: String) = Row(Modifier.padding(top = 10.dp), Arrangement.spacedBy(20.dp), Alignment.CenterVertically) {
    val ok = model.online && !model.busy
    Small("It was me", ok) { model.itWasMe(id) }; Act("Not me", shade.bad, ok) { model.open(Page.Question(id)) }
}
@Composable private fun ColumnScope.Changes(model: IdentityModel) {
    val seen = model.seen ?: return Waiting(model)
    val list = seen.changes
    if (list == null) { Title("No record of changes", top = 26.dp); Lead("The person who runs your GoreeCloud has not switched it on. You can still see every device under Devices."); return }
    val open = seen.open.size; val now = System.currentTimeMillis()
    Title(if (open == 0) "Nothing new" else "${counted(open)} ${if (open == 1) "change is" else "changes are"} new", top = 26.dp)
    if (list.isEmpty()) Lead("When something about your account changes, it appears here.")
    val lead = list.firstOrNull { it.asks } ?: list.firstOrNull()
    list.groupBy { dayName(it.at, now) }.entries.forEachIndexed { i, (day, ones) ->
        Words(day, 16, 24, shade.soft, Half, Modifier.padding(top = if (i == 0) 22.dp else 26.dp, bottom = 12.dp).semantics { heading() })
        for (c in ones) {
            Moment(c, { model.open(Page.Question(c.id)) }, if (c.asks) ({ Answers(model, c.id) }) else null)
            if (model.tip == 2 && c == lead) Tip(model, "This phone asks you", "If it was you, the line lights up. If not, Not me shuts everybody else out at once.", 78.dp, start = true)
        }
    }
    if (list.isNotEmpty()) Note("Kept for one year.", 14.dp)
}

/** A band in the page itself. Its arch, the shape of the print, reaches up to the thing that it explains. */
@Composable private fun Tip(model: IdentityModel, head: String, words: String, at: Dp?, start: Boolean = false) {
    val last = model.tip == TIPS - 1; val ground = Color(0xFF11403F); val act = Color(0xFF5EF2C0)
    val near = remember { BringIntoViewRequester() }
    LaunchedEffect(Unit) { if (model.tip > 0) near.bringIntoView() }
    Column(Modifier.bringIntoViewRequester(near).layout { m, c -> val more = 24.dp.roundToPx(); val p = m.measure(c.copy(minWidth = c.maxWidth + 2 * more, maxWidth = c.maxWidth + 2 * more)); layout(p.width - 2 * more, p.height) { p.place(-more, 0) } }.semantics { paneTitle = "Tip ${model.tip + 1} of $TIPS" }) {
        Canvas(Modifier.fillMaxWidth().height(0.dp)) {
            val d = 1.dp.toPx(); val x = if (at == null) size.width / 2 else if (start) at.toPx() + 22 * d else size.width - at.toPx() - 22 * d
            drawArc(ground, 180f, 180f, true, Offset(x - 22 * d, -19 * d), Size(44 * d, 38 * d)); drawArc(act, 180f, 180f, false, Offset(x - 11 * d, -11 * d), Size(22 * d, 22 * d), style = Stroke(4 * d, cap = StrokeCap.Butt))
        }
        Column(Modifier.fillMaxWidth().background(ground).padding(start = 24.dp, end = 24.dp, top = 20.dp, bottom = 8.dp)) {
            Words(head, 18, 26, Color.White, FontWeight(650)); Words(words, 16, 24, Color(0xFFD3E3E1), modifier = Modifier.padding(top = 2.dp))
            Row(Modifier.fillMaxWidth().padding(top = 6.dp), Arrangement.spacedBy(22.dp), Alignment.CenterVertically) {
                Act(if (last) "Done" else "Next tip", act) { model.nextTip() }; if (!last) Act("No more tips", Color.White) { model.noTips() }
                Spacer(Modifier.weight(1f)); Words("${model.tip + 1} of $TIPS", 15, 22, Color(0xFFD3E3E1))
            }
        }
    }
}

// --- One thing at a time ------------------------------------------------------------------------------------------------
@Composable private fun Pick(title: String, about: String, on: Boolean, choose: () -> Unit) = Line(title, about, start = { Mark(Sign.Phone, size = 34.dp, width = 1.6f) }, modifier = Modifier.selectable(on, role = Role.RadioButton, onClick = choose)) {
    val s = shade
    Canvas(Modifier.size(24.dp)) { val d = 1.dp.toPx(); drawCircle(if (on) s.good else s.edge, 11 * d, style = Stroke(2 * d)); if (on) drawCircle(s.good, 6 * d) }
}
@Composable private fun Lost(model: IdentityModel) {
    val me = model.seen?.me ?: return Sheet { Waiting(model) }
    var which by remember { mutableStateOf(me.passkeys.firstOrNull()?.id.orEmpty()) }
    val key = me.passkeys.find { it.id == which }; val now = System.currentTimeMillis()
    Sheet {
        BackBar { model.back() }; Title("Which one is gone?", top = 14.dp); Said(model); Gap(26)
        Column(Modifier.selectableGroup()) { Rows { for (k in me.passkeys) Pick(k.name, "Passkey, added ${since(k.added, now)}", k == key) { which = k.id }; Pick("Another device", "It has no passkey. It is signed out", key == null) { which = "" } } }
        Gap(18); Consequences(me, key); Push()
        Main(if (model.busy) "One moment" else if (key != null) "Lock out ${key.name}" else "Sign out everywhere else", 20.dp, enabled = !model.busy) { if (key != null) model.remove(key.id) else model.signOutOthers() }; Plain("Cancel", enabled = !model.busy) { model.back() }
    }
}
@Composable private fun Consequences(me: Me, key: Passkey?) {
    Lead(if (key != null) "“${key.name}” can no longer sign in. To be safe, everything else is signed out too, except this phone." else "Everything except this phone is signed out. Then change your password, if somebody could know it.")
    val rest = me.passkeys.filter { it != key }.map { it.name } + if (me.codes > 0) listOf("${me.codes} recovery ${if (me.codes == 1) "code" else "codes"}") else emptyList()
    if (key != null) Lead(if (rest.isEmpty()) "This is your last way in. Add another passkey or make recovery codes first." else "You still have ${listed(rest)}.", 14.dp)
}
@Composable private fun Remove(model: IdentityModel, id: String) {
    val me = model.seen?.me; val key = me?.passkeys?.find { it.id == id } ?: return Sheet { BackBar { model.back() }; Title("This passkey is gone", top = 14.dp) }
    val last = me.passkeys.size == 1 && me.codes == 0
    Sheet {
        BackBar { model.back() }; Middle(176.dp, listOf(true, true, false, true, true), "One line of your print is dark", 14.dp); Title("Remove “${key.name}”?", 36, 30.dp); Said(model); Consequences(me, key); Push()
        if (last) Main("Back to my account") { model.back() } else { Main(if (model.busy) "One moment" else "Remove it", enabled = !model.busy) { model.remove(id) }; Plain("Keep it", enabled = !model.busy) { model.back() } }
    }
}
@Composable private fun Question(model: IdentityModel, id: String) {
    val c = model.change(id) ?: return Sheet { BackBar { model.back() }; Title("This is not here any more", top = 14.dp) }
    val now = System.currentTimeMillis(); val ok = model.online && !model.busy
    Sheet {
        BackBar { model.back() }
        Middle(176.dp, if (c.asks) listOf(true, true, false, true, true) else List(5) { true }, if (c.asks) "One line of your print is dark" else "Every line of your print is lit", 14.dp)
        Title(if (c.asks) "Was this you?" else short(c), if (c.asks) 40 else 34, 30.dp); Said(model); Gap(22)
        Rows {
            if (c.asks || c.about.isNotEmpty()) Line(short(c), if (c.about.isNotEmpty() && c.kind.startsWith("passkey")) "Named ${c.about}" else c.about)
            if (c.before.isNotEmpty() && c.after.isNotEmpty() && c.kind != "app") Line(c.after, "Before: ${c.before}")
            Line("${dayName(c.at, now)}, ${clock(c.at)}", if (c.by == "person") c.device.ifEmpty { "Device not known" } else from(c).replaceFirstChar { it.uppercaseChar() })
            if (c.newDevice) Line("New for you", "This device never signed in before")
            if (c.mine.isNotEmpty()) Line(if (c.mine == "no") "You said that this was somebody else" else "You said that it was you", if (c.mine == "no") "The person who runs your GoreeCloud sees that" else "")
        }
        Push()
        if (c.asks) {
            Main(if (model.busy) "One moment" else "Yes, it was me", 20.dp, enabled = ok) { model.itWasMe(id) }
            Quiet("No, protect my account", color = shade.bad, enabled = ok) { model.notMe(id) }
            Note(if (c.kind == "passkey-added") "This removes the passkey and signs out every other device. You show once more that it is you." else "This signs out every other device. You show once more that it is you.", 12.dp)
        }
    }
}
@Composable private fun Secured(model: IdentityModel, page: Page.Secured) = Sheet {
    val good: @Composable () -> Unit = { Words("Done", 16, 24, shade.good, Half) }
    Gap(24); Middle(176.dp, SECOND, "Two lines of your print are dark", 14.dp); Title(page.title, 38, 30.dp); Said(model); Gap(20)
    Rows {
        if (page.removed != null) Line("The passkey “${page.removed}” is removed", "It cannot sign in again", end = good)
        Line("Every other device is signed out", "This phone stays signed in", end = good)
        if (page.told) Line("The person who runs your GoreeCloud sees it", "Under Changes, as new", end = good)
    }
    Lead("Somebody may know your password. Choose a new one, then make new recovery codes.", 22.dp); Push()
    Main("Choose a new password", 20.dp, enabled = !model.busy) { model.show(Tab.You); model.leave(Step.Password) }; Plain("Later") { model.show(Tab.You) }
}

// --- Settings -------------------------------------------------------------------------------------------------------------
@Composable private fun Part(title: String, content: @Composable ColumnScope.() -> Unit) { Gap(38); Heading(title); Rows(content) }
@Composable private fun Help(title: String, text: String) {
    var open by remember { mutableStateOf(false) }
    Line(title, if (open) text else "", press = { open = !open }) { Mark(if (open) Sign.Down else Sign.Next, shade.soft, 20.dp, 2f) }
}
/** The same profile as in My account in the browser. Name, username and email address come from the person who runs the server. */
@Composable private fun Profile(model: IdentityModel, me: Me, doors: Doors) = Column {
    val name = me.name.ifEmpty { me.username }; val ok = model.online && !model.busy
    Heading("Profile")
    Row(Modifier.fillMaxWidth().padding(top = 4.dp, bottom = 20.dp), Arrangement.spacedBy(18.dp), Alignment.CenterVertically) {
        Portrait(name, model.photo, 116.dp)
        Column(Modifier.weight(1f)) {
            Words(name, 22, 28, weight = FontWeight(650)); Words(me.username, 16, 24, shade.soft)
            if (me.photos) {
                Act(if (model.busy) "One moment" else if (me.photo > 0) "Change photo" else "Add a photo", shade.good, ok) { doors.picture() }
                if (me.photo > 0) Act("Remove photo", enabled = ok) { model.removePhoto() }
            }
        }
    }
    Rows { Line(me.email.ifEmpty { "None" }, "Email address") }
    Note((if (me.photos) "Your photo is kept on your own GoreeCloud. For now only you see it, here and in My account. " else "") + "Is a name or address wrong? Ask the person who runs your GoreeCloud.")
}
/** A picture under a round frame. It is dark in both themes, so that nothing around it changes how it looks. */
@Composable private fun Place(model: IdentityModel) {
    val picture = model.chosen ?: return LaunchedEffect(Unit) { model.back() }
    var at by remember(picture) { mutableStateOf(Placing(picture.width, picture.height)) }
    // The clock and the signs beside it have to stay readable on the dark page.
    val view = LocalView.current; val night = isSystemInDarkTheme()
    DisposableEffect(night) {
        val bars = (view.context as? Activity)?.window?.let { WindowCompat.getInsetsController(it, view) }
        bars?.isAppearanceLightStatusBars = false; bars?.isAppearanceLightNavigationBars = false
        onDispose { bars?.isAppearanceLightStatusBars = !night; bars?.isAppearanceLightNavigationBars = !night }
    }
    CompositionLocalProvider(LocalShade provides Dark) {
        Box(Modifier.fillMaxSize().background(Dark.ground)) {
            Sheet {
                Row(Modifier.fillMaxWidth().heightIn(min = 48.dp), Arrangement.SpaceBetween, Alignment.CenterVertically) { Words("Identity", 17, 24, weight = Half); Act("Cancel", enabled = !model.busy) { model.back() } }
                Title("Place your photo", 36, 16.dp); Said(model); Gap(24)
                val step = .08f
                Canvas(Modifier.fillMaxWidth().aspectRatio(1f).clipToBounds()
                    .pointerInput(picture) { val frame = size.width * FRAME; detectTransformGestures { _, pan, zoom, _ -> at = at.sized(at.zoom * zoom).moved(pan.x / frame, pan.y / frame) } }
                    .semantics { contentDescription = "Your photo in a round frame"; role = Role.Image
                        customActions = listOf(CustomAccessibilityAction("Move left") { at = at.moved(-step, 0f); true }, CustomAccessibilityAction("Move right") { at = at.moved(step, 0f); true },
                            CustomAccessibilityAction("Move up") { at = at.moved(0f, -step); true }, CustomAccessibilityAction("Move down") { at = at.moved(0f, step); true }) }) {
                    val whole = size.width; val frame = whole * FRAME
                    drawIntoCanvas { it.nativeCanvas.apply { save(); concat(at.matrix(whole, frame)); drawBitmap(picture, 0f, 0f, PHOTO_PAINT); restore() } }
                    val hole = Path().apply { fillType = PathFillType.EvenOdd; addRect(Rect(Offset.Zero, size)); addOval(Rect(center, frame / 2)) }
                    drawPath(hole, Dark.ground.copy(alpha = .72f)); drawCircle(Dark.main, frame / 2, style = Stroke(3.dp.toPx()))
                }
                Row(Modifier.fillMaxWidth().padding(top = 20.dp), Arrangement.spacedBy(16.dp), Alignment.CenterVertically) {
                    Words("Size", 16, 24, weight = Half)
                    Slider(at.zoom, { at = at.sized(it) }, Modifier.weight(1f).semantics { contentDescription = "Size" }, valueRange = 1f..4f, colors = SliderDefaults.colors(thumbColor = Dark.main, activeTrackColor = Dark.main, inactiveTrackColor = Dark.rest))
                    Act("Turn", Dark.main) { at = at.turned() }
                }
                Lead("Where it was taken and other hidden details are removed before it is saved.", 8.dp); Push()
                Main(if (model.busy) "One moment" else "Use this photo", 20.dp, enabled = !model.busy) { model.usePhoto(at) }
            }
        }
    }
}
private const val FRAME = .83f
private val PHOTO_PAINT = android.graphics.Paint(android.graphics.Paint.FILTER_BITMAP_FLAG)

/** Ideas to try before they are finished. */
@Composable private fun LabsPage(model: IdentityModel, doors: Doors) = Sheet {
    val labs = model.labs; val some = labs.ideas.isNotEmpty()
    LaunchedEffect(Unit) { model.labs(labs.looked()) }
    BackBar { model.back() }; Room(some, if (some) 166.dp else 224.dp, Modifier.padding(top = if (some) 30.dp else 34.dp).align(Alignment.CenterHorizontally)); Title("GoreeCloud Labs", top = if (some) 28.dp else 40.dp)
    if (!some) {
        Gap(26); Words("Nothing to try right now", 22, 28, weight = FontWeight(650), modifier = Modifier.semantics { heading() }); Lead("New ideas for Identity come here first, before they are finished. Each one stays off until you turn it on.", 6.dp); Gap(26)
        Rows { Switch("Tell me about new ones", "A dot in Settings, never an alert", labs.tell) { model.labs(labs.copy(tell = it)) } }
        return@Sheet
    }
    Lead("Try it before it is finished. Turning one off puts everything back."); Gap(22)
    val contact = model.seen?.me?.contact.orEmpty()
    Rows {
        for (idea in labs.ideas) {
            Row(Modifier.fillMaxWidth().toggleable(labs.isOn(idea.id), role = Role.Switch) { model.labs(labs.turned(idea.id, it)) }.padding(top = 15.dp), Arrangement.spacedBy(16.dp), Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) { Words(idea.name, 17, 25, weight = Half); Words(idea.does, 15, 22) }; Knob(labs.isOn(idea.id))
            }
            Row(Modifier.fillMaxWidth().heightIn(min = 48.dp).padding(bottom = 6.dp), Arrangement.spacedBy(16.dp), Alignment.CenterVertically) {
                Words(idea.risk, 15, 22, shade.soft, modifier = Modifier.weight(1f))
                if (contact.isNotEmpty()) Act("Tell us", shade.soft, under = true, label = "Tell us about ${idea.name}") { doors.mail("GoreeCloud Labs: ${idea.name}", "How did it go?\n\n\nIdentity for Android ${BuildConfig.VERSION_NAME}, Android ${android.os.Build.VERSION.RELEASE}") }
            }
            Rule()
        }
    }
    Quiet("Turn all of them off", 22.dp) { model.labs(labs.allOff()) }
}

@Composable private fun Settings(model: IdentityModel, doors: Doors) = Sheet {
    val me = model.seen?.me
    BackBar { model.back() }; Title("Settings", top = 10.dp); Said(model); Gap(26)
    if (me != null) Profile(model, me, doors)
    Part("On this phone") {
        Switch("Alerts about my account", "A new passkey, password or device", model.alerts) { on -> if (on) doors.askForAlerts { model.choose(alerts = it) } else model.choose(alerts = false) }
        Switch("Lock this app", if (model.canLock) "Opens with your fingerprint, face or PIN" else "Set a screen lock on this phone first", model.lock && model.canLock, model.canLock) { model.choose(lock = it) }
        Switch("Show details in widgets and alerts", "Anyone who sees your screen can read them", model.details) { model.choose(details = it) }
        val shots = doors.screenshots.choices.app
        Switch("Allow screenshots", if (shots == GoreeScreenshotMode.Block) "Off, because this app shows how you sign in" else "Until you leave the app", shots != GoreeScreenshotMode.Block) { doors.screenshots.choose(if (it) GoreeScreenshotMode.UntilLeaving else GoreeScreenshotMode.Block) }
        Switch("Frosted glass", "On the bar at the bottom", model.glass) { model.choose(glass = it) }
    }
    Part("AI") { Line("Not used", "Identity has no AI feature and sends nothing to one") }
    Part("GoreeCloud Labs") {
        Line("Try new ideas", model.labs.about, press = { model.open(Page.Labs) }, end = {
            if (model.labs.fresh > 0) Spacer(Modifier.size(10.dp).background(shade.good, CircleShape).semantics { contentDescription = "New" })
            Mark(Sign.Next, shade.soft, 20.dp, 2f)
        })
    }
    Part("Help") {
        Help("I lost my phone", "Use Devices, then “I lost a device”, on another phone or in the browser. No other device? Sign in with your password and a recovery code. No codes left? Ask the person who runs your GoreeCloud to start your account over.")
        Help("I have a new phone", "Install this app there and sign in with your old phone, or with your password and a recovery code. Then add a passkey on the new phone, and lock out the old one here.")
        Help("I forgot my password", "Your passkey still signs you in. Ask the person who runs your GoreeCloud for a new password.")
    }
    Part("Support") {
        if (me?.contact?.isNotEmpty() == true) {
            Line("Report a problem", "Opens your mail app. You see everything before you send it", press = { doors.mail("GoreeCloud Identity: a problem", "What happened?\n\n\nWhat did you expect?\n\n\nIdentity for Android ${BuildConfig.VERSION_NAME}, Android ${android.os.Build.VERSION.RELEASE}") })
            Line("Report a security problem", "Goes only to the person who runs this", press = { doors.mail("GoreeCloud Identity: a security problem", "What did you notice? Please leave out passwords and codes.\n\n") })
        }
        Line("Show the tips again", "Three short tips", press = { model.tipsAgain() }); Line("Go through setup again", "Shows each step. Changes nothing by itself", press = { model.setupAgain() })
        Line("Source code and licenses", "Opens GitHub", press = { doors.web("https://github.com/GoreeCloud/identity") })
    }
    Part("This account") { Line(model.server, "Signed in as ${me?.username.orEmpty()}") { Act("Sign out", enabled = !model.busy) { model.signOutHere() } } }
    Row(Modifier.padding(top = 36.dp), Arrangement.spacedBy(16.dp), Alignment.CenterVertically) { Tile(64.dp); Column { Words("GoreeCloud Identity", weight = Half); Words("One you. Every app. Version ${BuildConfig.VERSION_NAME}", 15, 22, shade.soft) } }
}
