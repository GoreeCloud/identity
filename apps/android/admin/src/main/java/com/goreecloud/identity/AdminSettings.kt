// SPDX-License-Identifier: Apache-2.0
package com.goreecloud.identity

import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import com.goreecloud.identity.admin.BuildConfig
import com.goreecloud.ui.material3.GoreeScreenshotMode

// --- Settings -----------------------------------------------------------------------------------------------------------------------------------
@Composable internal fun Apps(model: AdminModel, office: Office) = Sheet {
    BackBar { model.back() }; Title(if (office.apps.isEmpty()) "No apps yet" else "${counted(office.apps.size)} ${if (office.apps.size == 1) "app" else "apps"}", 38, 8.dp)
    Lead(if (office.apps.isEmpty()) "They appear here once you connect them on the server." else "They sign people in through Identity. A new app needs a review first, then a command on the server connects it."); Gap(24)
    Rows { for (a in office.apps) {
        var open by remember(a.name) { mutableStateOf(false) }; val who = office.people.filter { !it.apps[a.name].isNullOrEmpty() }.map { it.first }
        Line(a.title, (a.host.ifEmpty { "On the phone" }) + ". " + (if (a.chosen) if (who.isEmpty()) "Nobody yet" else "Only ${listed(who)}" else if (a.client in OWN_LIST) "Only people on its own list" else "Everyone with an account"), press = { open = !open }, start = { Image(painterResource(iconOf(a.name)), null, Modifier.size(44.dp)) }) { Mark(if (open) Sign.Down else Sign.Next, shade.soft, 20.dp, 2f) }
        if (open) { Column(Modifier.padding(vertical = 12.dp)) { Words("What it may do", 15, 22, weight = Half); for (m in a.may) Words(m.replaceFirstChar(Char::uppercaseChar), 15, 22, shade.soft, modifier = Modifier.padding(top = 6.dp)) }; Rule() }
    } }
}
@Composable internal fun Runs(model: AdminModel, office: Office) = Sheet {
    BackBar { model.back() }; Title("Who runs this", 38, 8.dp); Gap(24); Rows { Line(office.me?.name.orEmpty(), "Administrator, that is you") }
    Lead("A second administrator keeps your family from being locked out if something happens to you.", 20.dp); Lead("Only a command on the server makes one. This app cannot do it, so nobody who takes your phone can, either.")
}
@Composable internal fun Reports(model: AdminModel, office: Office) {
    var text by remember { mutableStateOf(office.contact) }
    val fine = text.isBlank() || Regex("[A-Za-z0-9._+-]{1,64}@(?:[a-z0-9-]+\\.)+[a-z]{2,63}").matches(text.trim()); var tried by remember { mutableStateOf(false) }
    val save = { tried = true; if (fine) model.reportsTo(text) }
    Sheet { BackBar { model.back() }; Title("Where do problem reports go?", 36, 14.dp); Lead("The Identity app and My account have a button for reporting a problem. It writes an email to this address."); Said(model); Field("Email address", text, { text = it }, hint = "Everyone with an account can see it. Leave it empty for nobody", wrong = if (tried && !fine) "This is no email address" else null, type = KeyboardType.Email, last = true, done = save); Push(); Main(if (model.busy) "One moment" else "Save", 24.dp, enabled = !model.busy, press = save) }
}
@Composable internal fun Settings(model: AdminModel, office: Office, doors: Doors) = Sheet {
    val me = office.me; val about = "Identity Admin for Android ${BuildConfig.VERSION_NAME}, Android ${android.os.Build.VERSION.RELEASE}"
    BackBar { model.back() }; Title("Settings", 38, 8.dp); Said(model); Gap(26); Heading("Profile"); Rows { Line(me?.name.orEmpty(), "Opens in the Identity app", press = { doors.identity() }, start = { Face(me?.name.orEmpty(), 48.dp) }) }
    Part("On this phone") {
        Switch("Alerts", "A new passkey, device or “Not me”", model.alerts) { on -> if (on) doors.askForAlerts { model.choose(alerts = it) } else model.choose(alerts = false) }
        Switch("Show names in widgets and alerts", "Anyone who sees your screen can read them", model.names) { model.choose(names = it) }
        Line("Closes by itself", "After 30 minutes without use, or 8 hours")
        val shots = doors.screenshots.choices.app
        Switch("Allow screenshots", if (shots == GoreeScreenshotMode.Block) "Off, because this app shows how people sign in" else "Until you leave the app. Never of a password", shots != GoreeScreenshotMode.Block) { doors.screenshots.choose(if (it) GoreeScreenshotMode.UntilLeaving else GoreeScreenshotMode.Block) }
        Switch("Frosted glass", "On the bar at the bottom", model.glass) { model.choose(glass = it) }
    }
    Part("Your Identity") {
        Line("Apps", if (office.apps.isEmpty()) "None yet" else "${counted(office.apps.size)} ${if (office.apps.size == 1) "is" else "are"} connected", press = { model.open(Page.Apps) }); Line("Who runs this", "${me?.name.orEmpty()}, that is you", press = { model.open(Page.Runs) })
        Line("Problem reports go to", if (model.asked > 0) "The server changes this now" else office.contact.ifEmpty { "Nobody" }) { Act("Change", enabled = model.asked == 0L) { model.open(Page.Reports) } }
    }
    Part("AI") { Line("Not used", "Identity Admin has no AI feature and sends nothing to one") }
    Part("GoreeCloud Labs") { Line("Try new ideas", model.labs.about, press = { model.open(Page.Labs) }, end = { if (model.labs.fresh > 0) Spacer(Modifier.size(10.dp).background(shade.good, CircleShape).semantics { contentDescription = "New" }); Mark(Sign.Next, shade.soft, 20.dp, 2f) }) }
    Part("Support") {
        if (office.contact.isNotEmpty()) {
            Line("Report a problem", "You see everything before you send it", press = { doors.mail("Identity Admin: a problem", "What happened?\n\n\nWhat did you expect?\n\n\n$about") }); Line("Report a security problem", "Stays private", press = { doors.mail("Identity Admin: a security problem", "What did you notice? Please leave out passwords and codes.\n\n") })
        }
        Line("Show the tips again", "Three short tips", press = { model.tipsAgain() }); Line("Go through setup again", "Changes nothing by itself", press = { model.setupAgain() }); Line("Source code and licenses", "Opens GitHub", press = { doors.web("https://github.com/GoreeCloud/identity") })
    }
    Quiet("Sign out", 30.dp, enabled = !model.busy) { model.leave() }
    Row(Modifier.padding(top = 32.dp), Arrangement.spacedBy(16.dp), Alignment.CenterVertically) { AdminTile(64.dp); Column { Words("GoreeCloud Identity Admin", weight = Half); Words("One you. Every app. Version ${BuildConfig.VERSION_NAME}", 15, 22, shade.soft) } }
}
