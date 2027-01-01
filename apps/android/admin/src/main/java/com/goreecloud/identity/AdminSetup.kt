// SPDX-License-Identifier: Apache-2.0
package com.goreecloud.identity

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp

// --- The first start, and the closed door -------------------------------------------------------------------------------------
@Composable private fun StepBar(model: AdminModel, n: Int) = Row(Modifier.fillMaxWidth().heightIn(min = 48.dp), Arrangement.SpaceBetween, Alignment.CenterVertically) {
    Words("Step $n of 3", 16, 24, shade.soft, Half); if (model.again) Act("Leave setup") { model.leaveSetup() }
}
@Composable internal fun SetupPages(model: AdminModel, alerts: () -> Unit) {
    if (model.pages.lastOrNull() == Page.Address) return Address(model)
    val back: (() -> Unit)? = when { model.step == Setup.SignIn -> ({ model.step = Setup.Welcome }); model.step == Setup.OtherPhone -> ({ model.step = Setup.SignIn }); model.again && model.step == Setup.Alerts -> ({ model.step = Setup.SignIn })
        model.again && model.step == Setup.First -> ({ model.step = Setup.Alerts }); model.again -> model::leaveSetup; else -> null }
    BackHandler(back != null) { model.problem = null; back?.invoke() }
    key(model.step) { Sheet {
        when (model.step) {
            Setup.Welcome -> {
                Brand(); Centered(56.dp) { Doorway(270.dp, "A doorway. Its arch is still unlit", it, 0, false) }; Push(); Title("You hold\nthe door.", 46)
                Lead("Let family and friends in, and see every change to their accounts. Only you can open this app.", 14.dp); Main("Begin", 28.dp) { model.step = Setup.SignIn }
                if (model.again) Plain("Not now") { model.leaveSetup() }
            }
            Setup.SignIn -> {
                StepBar(model, 1); Centered(20.dp) { Doorway(226.dp, "A third of the arch is lit", it, 1, false) }; Push(); Title("Sign in with your fingerprint, face or PIN", 34)
                if (model.again) { Lead("You are signed in. Next time, your passkey opens the door again."); Main("Go on", 26.dp) { model.step = Setup.Alerts } } else {
                    Lead("This app opens only with the passkey of an administrator. A password is not enough here."); Said(model); Gap(22)
                    Rows { Line(model.server.ifEmpty { "No address yet" }, "Your Identity Admin, on your private network", modifier = Modifier) { Act("Change", enabled = !model.busy) { model.open(Page.Address) } } }
                    Main(if (model.busy) "One moment" else "Sign in with a passkey", 26.dp, true, !model.busy && model.server.isNotEmpty()) { model.signIn() }
                    Plain("My passkey is on another phone", enabled = !model.busy) { model.problem = null; model.step = Setup.OtherPhone }
                }
            }
            Setup.OtherPhone -> {
                BackBar { model.step = Setup.SignIn }; TwoPhones(Modifier.padding(top = 20.dp).align(Alignment.CenterHorizontally)); Push(); Title("Use your other phone", 36); Lead("Keep both close, with Bluetooth on."); Gap(20)
                Hops("Press the button below, and choose a different device.", "This phone shows a square code. Scan it with the other phone's camera.", "Use your fingerprint, face or PIN there.")
                Said(model); Main(if (model.busy) "One moment" else "Sign in with a passkey", 28.dp, true, !model.busy && model.server.isNotEmpty()) { model.signIn() }
            }
            Setup.Alerts -> {
                StepBar(model, 2); Centered(20.dp) { Doorway(226.dp, "Two thirds of the arch are lit", it, 2, false) }; Push(); Title("Know when an account changes", 34)
                Lead("A new passkey, a new device, or somebody who says “Not me”: this phone tells you. The lock screen shows no names."); Main("Turn on alerts", 26.dp, press = alerts); Plain("Not now") { model.alertsChosen(false) }
            }
            Setup.First -> {
                StepBar(model, 3); Centered(20.dp) { Doorway(226.dp, "The whole arch is lit, and a place is open", it, 3, true, Middle.Open) }; Push()
                Title(if ((model.seen?.people?.size ?: 0) > 1) "Who comes in next?" else "Who comes in first?", 34); Lead("Only you can add people. Nobody can sign up alone, and nobody you add can add others.")
                Main("Add a person", 26.dp) { model.finishSetup(true) }; Plain("Later") { model.finishSetup(false) }
            }
        }
    } }
}
@Composable internal fun Address(model: AdminModel) {
    BackHandler { model.back() }
    var text by remember { mutableStateOf(model.server) }; var wrong by remember { mutableStateOf<String?>(null) }
    val save = { wrong = model.address(text) }
    Sheet { BackBar { model.back() }; Title("Where is your Identity Admin?", 36, 14.dp); Lead("The command that switched it on named this address. It is not the address where people sign in."); Field("Address", text, { text = it; wrong = null }, hint = "For example identity-admin.example.org", wrong = wrong, type = KeyboardType.Uri, last = true, done = save); Push(); Main("Save", 24.dp, press = save) }
}
@Composable internal fun Locked(model: AdminModel) = Sheet {
    Brand(); Centered(56.dp) { Doorway(256.dp, "A closed doorway", it, middle = Middle.Shut) }; Push(); Title(model.hello?.let { "Welcome back, $it" } ?: "The door is closed", 40)
    Lead("Your passkey opens the door. After 30 minutes without use, it closes by itself."); Said(model); Main(if (model.busy) "One moment" else "Sign in with a passkey", 28.dp, true, !model.busy) { model.signIn() }
}
@Composable internal fun Away(model: AdminModel, doors: Doors) = Sheet {
    Brand(); Centered(40.dp) { Doorway(226.dp, "A doorway far away. Its arch is unlit", it, 0, false) }; Push(); Title("The door is at home", 38)
    Lead("This app reaches your Identity only over your private network. Turn on NetBird, then try again."); Said(model); Main("Open NetBird", 28.dp) { doors.network() }; Plain(if (model.busy || model.looking) "One moment" else "Try again", enabled = !model.busy && !model.looking) { model.tryAgain() }
}
@Composable internal fun NotYou(model: AdminModel, doors: Doors) = Sheet {
    Brand(); Centered(40.dp) { Doorway(226.dp, "The doorway is closed", it, 0, middle = Middle.Shut) }; Push(); Title("This app is not for you", 38)
    Lead("It is for the person who runs this GoreeCloud. Your own account is in the Identity app."); Said(model); Main("Open Identity", 28.dp) { doors.identity() }; Plain("Sign in as somebody else", enabled = !model.busy) { model.somebodyElse() }
}
