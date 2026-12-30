// SPDX-License-Identifier: Apache-2.0
package com.goreecloud.identity

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp

// --- Looking after people ------------------------------------------------------------------------------------------------------------------
@Composable private fun Gone(model: AdminModel) = Sheet { BackBar { model.back() }; Title("This is not here", 36, 14.dp); Lead("It has changed in the meantime.") }
@Composable internal fun One(model: AdminModel, office: Office, id: String) {
    val p = model.person(id) ?: return Gone(model); val now = System.currentTimeMillis(); val ok = !model.busy; val first = p.first; val need = p.state.needs
    Sheet {
        BackBar { model.back() }; Centered(6.dp) { Print(p.state.lines, 150.dp, if (need == null && !p.setup) "$first’s print is complete" else "$first’s print has dark lines", it) }; Title(p.name, 36, 24.dp)
        Lead(when {
            p.paused -> "Somebody typed ${some(p.tries, "wrong password")}. $first can still sign in with a passkey, and the pause ends by itself."
            p.ended -> "$first never used the first password. Start over to make a new one."
            p.setup -> "$first has not finished setting up." + if (p.ends > 0) " The first password ends ${until(p.ends, now)}." else ""
            need != null -> "$first can get in, but ${need.second}. Ask $first to ${if (p.passkeys.isEmpty()) "add one" else "make new ones"} in the Identity app."
            else -> "Nothing is missing."
        }); Said(model)
        if (p.paused) Quiet("End the pause", 18.dp, enabled = ok) { model.endPause(p) }
        if (office.apps.isNotEmpty()) { Gap(30); Heading("Apps $first may use"); Rows { for (a in office.apps) if (a.chosen) Chosen(a, p.apps[a.name].orEmpty(), ok) { model.may(id, a, it) } else Line(a.title, if (a.client in OWN_LIST) "Keeps its own list of people" else "Everyone may") { if (a.client !in OWN_LIST) Right("Yes") } } }
        Gap(34); Heading("How $first signs in")
        Rows {
            for (k in p.passkeys) Line(k.name, "Passkey, added ${since(k.added, now)}") { if (!p.you) Act("Lost it", enabled = ok, label = "${k.name} is lost") { model.lost(p, k) } }
            Line("Password", if (p.password > 0) "${if (p.setup) "Made" else "Changed"} ${since(p.password, now)}" else "None"); Line("Recovery codes", "${p.codes} of ${office.allCodes} left", below = { Codes(p.codes.coerceIn(0, office.allCodes), office.allCodes) }); Line("Username", p.username); Line("Email address", p.email.ifEmpty { "None" })
        }
        Gap(34); Heading("Where $first is signed in")
        val places = model.places
        Rows { if (places == null) Line("Looking", "") else if (places.isEmpty()) Line("Nowhere", "") else for (w in places) Line(w.title, listOf(w.about, ago(w.used, now)).filter { it.isNotEmpty() }.joinToString(". ")) }
        Act("Sign out everywhere", enabled = ok, under = true) { model.signOut(p) }
        if (p.you) Note("This is your own account. Passkeys, codes and the password are in the Identity app.", 14.dp) else { Gap(26); Rows { Line("Start over", "$first lost everything and needs a new first password", press = { model.open(Page.Over(id)) }) } }
    }
}
@Composable private fun Sure(first: String, on: Boolean, turn: (Boolean) -> Unit) = Row(Modifier.fillMaxWidth().toggleable(on, role = Role.Checkbox, onValueChange = turn).padding(vertical = 14.dp), Arrangement.spacedBy(16.dp), Alignment.CenterVertically) {
    val s = shade
    Box(Modifier.size(28.dp).border(2.dp, if (on) s.main else s.edge, RoundedCornerShape(8.dp)).background(if (on) s.main else Color.Transparent, RoundedCornerShape(8.dp)), Alignment.Center) { if (on) Mark(Sign.Check, s.glyph, 20.dp, 3f) }
    Words("I am talking to $first in person, or on a call that I started", modifier = Modifier.weight(1f))
}
@Composable internal fun Over(model: AdminModel, id: String) {
    val p = model.person(id)?.takeIf { !it.you } ?: return Gone(model); var sure by remember { mutableStateOf(false) }
    Sheet {
        BackBar { model.back() }; Centered(6.dp) { Print(null, 150.dp, "${p.first}’s print goes dark", it) }; Title("Start ${p.first} over?", 36, 24.dp); Said(model)
        Lead("${p.first}’s passkeys, password and codes stop working, and every device is signed out. Files and apps stay."); Lead("You get a new first password to hand over."); Gap(20); Rows { Sure(p.first, sure) { sure = it }; Rule() }
        Push(); Main(if (model.busy) "One moment" else "Start over", 20.dp, enabled = sure && !model.busy) { model.startOver(p) }; Plain("Keep it as it is", enabled = !model.busy) { model.back() }
    }
}
/** A change is a line. It is dark until the administrator has looked at it. */
@Composable private fun OneLine(c: Moment, first: String, open: () -> Unit) {
    val s = shade; val odd = if (c.seen == 0L) strange(c, first) else ""
    Row(Modifier.fillMaxWidth().height(IntrinsicSize.Min).padding(bottom = 7.dp).clickable(onClickLabel = "See more", role = Role.Button, onClick = open), Arrangement.spacedBy(20.dp)) {
        Spacer(Modifier.width(9.dp).fillMaxHeight().background(if (odd.isNotEmpty()) s.bad else if (c.seen == 0L) s.rest else s.lit, RoundedCornerShape(5.dp)))
        Column(Modifier.weight(1f).padding(top = 8.dp, bottom = 14.dp)) { Words(title(c), weight = Half); Words(about(c), 15, 22, s.soft); if (odd.isNotEmpty()) Words(odd, 15, 22, s.bad, Half) }
    }
}
@Composable internal fun Changes(model: AdminModel, office: Office) {
    val open = office.open.size; val now = System.currentTimeMillis()
    Title(if (open == 0) "Nothing new" else "${counted(open)} new ${if (open == 1) "change" else "changes"}", 38, 26.dp)
    if (office.changes.isEmpty()) Lead("Every change to an account waits for you here.")
    // What is new comes first, however old it is.
    val list = office.changes.take(200); val lead = (list.firstOrNull { it.seen == 0L } ?: list.firstOrNull())?.id
    list.groupBy { dayName(it.at, now) }.entries.forEachIndexed { i, (day, ones) ->
        Words(day, 16, 24, shade.soft, Half, Modifier.padding(top = if (i == 0) 22.dp else 26.dp, bottom = 12.dp).semantics { heading() })
        for (c in ones) {
            OneLine(c, office.first(c)) { model.open(Page.Change(c.id)) }
            if (model.tip == 1 && c.id == lead) Tip(1, TIPS, "Did you expect this?", "Open a change to see where it came from. Say that you know about it, or lock the account with one press.", 78.dp, start = true, next = model::nextTip, stop = model::noTips)
        }
    }
    Note("Nobody can change or remove an entry. Kept for one year.")
}
@Composable internal fun OneChange(model: AdminModel, office: Office, id: String) {
    val c = model.change(id) ?: return Gone(model); val first = office.first(c); val now = System.currentTimeMillis(); val waits = c.seen == 0L && c.by != "admin"; val there = office.people.find { it.id == c.person }; val ok = !model.busy
    Sheet {
        BackBar { model.back() }; Centered(6.dp) { Doorway(160.dp, if (waits) "Somebody unknown stands in the doorway" else "The doorway of your GoreeCloud", it, middle = if (waits) Middle.Open else Middle.You) }
        Title(if (waits) if (there?.you == true) "Did you do this?" else "Did $first expect this?" else title(c), 36, 26.dp)
        Lead(when { there?.you == true && waits -> "If not, change your password in the Identity app and sign out everywhere else."; c.by == "admin" -> "You or another administrator did this."; c.by == "server" -> "Somebody with access to the server itself did this."; else -> "Ask $first in person, or on a call that you start." }); Said(model); Gap(22)
        Rows {
            if (c.kind == "app") { Line(title(c), "Before: ${MAY.find { it.first == c.before }?.second ?: c.before}"); } else Line(what(c), if (c.before.isNotEmpty()) "Before: ${c.before}" else "${dayName(c.at, now)}, ${clock(c.at)}")
            if (c.kind == "app" || c.before.isNotEmpty()) Line("${dayName(c.at, now)}, ${clock(c.at)}", "")
            if (c.by == "person") {
                (c.device.ifEmpty { "Device not known" }).let { if (c.newDevice) Odd(it, "New for $first") else Line(it, "Known for $first") }
                if (c.newAddress) Odd(c.address.ifEmpty { "Network address no longer kept" }, "New for $first") else if (c.address.isNotEmpty()) Line(c.address, "Network address")
                Line(proof(c.how), "How this person proved to be $first")
            } else if (c.by == "unknown") Odd("Not known who", "Identity did not record who did this") else Line(if (c.by == "admin") office.people.find { it.id == c.admin }?.name ?: "An administrator" else "A command on the server", if (c.by == "admin") "In Identity Admin" else "")
            if (c.told > 0) if (c.mine == "no") Odd("“It was somebody else”", "$first said so ${since(c.told, now)}, ${clock(c.told)}") else Line("“It was me”", "$first said so ${since(c.told, now)}, ${clock(c.told)}")
            if (c.seen > 0 && c.by != "admin") Line(if (c.answer == "protected") "You protected the account" else "You know about this", "${dayName(c.seen, now)}, ${clock(c.seen)}")
        }
        Push()
        if (waits) Main(if (model.busy) "One moment" else "I know about this", 20.dp, enabled = ok) { model.known(c) }
        if (c.by != "admin" && c.answer != "protected" && there != null && !there.you) Quiet("This was not $first", color = shade.bad, enabled = ok) { model.open(Page.Protect(id)) }
    }
}
@Composable internal fun Protect(model: AdminModel, office: Office, id: String) {
    val c = model.change(id) ?: return Gone(model); val first = office.first(c)
    val back = when (c.kind) { "email" -> "The old email address comes back"; "name" -> "The old name comes back"; "username" -> "The old username comes back"; else -> null }
    Sheet {
        BackBar { model.back() }; Centered(6.dp) { Print(null, 150.dp, "$first’s print goes dark", it) }; Title("Protect $first’s account?", 36, 24.dp); Lead("This stops whoever is in there, at once."); Said(model); Gap(20)
        Rows { Line("Every device is signed out", "In every app"); Line("Every way in stops working", "Passkeys, password and codes"); if (back != null && c.before.isNotEmpty()) Line(back, c.before); Line("$first’s files stay", "") }
        Note("Then you get a new first password to give to $first yourself."); Push(); Main(if (model.busy) "One moment" else "Protect the account", 20.dp, enabled = !model.busy) { model.protect(c) }; Plain("Cancel", enabled = !model.busy) { model.back() }
    }
}
@Composable internal fun Protected(model: AdminModel, office: Office) = Sheet {
    val h = model.handed ?: return@Sheet
    Centered(30.dp) { Closing(186.dp, "The doorway is closed", it, model.moves, model::moved) }; Title("${h.first}’s ${h.why.heading}", 36, 28.dp); Gap(20)
    Rows { Line("Every device is signed out", "") { Right("Done") }; Line("Passkeys, password and codes stop working", "") { Right("Done") }; Line("${h.first}’s files stay", "") { Right("Safe") } }
    Lead("Give ${h.first} the new first password when you speak. It is shown only once.", 20.dp); Push(); Main("Show the first password", 20.dp) { model.showPassword() }
}
private val AREAS = listOf("rules", "apps", "backup", "first", "closed")
@Composable internal fun Checks(model: AdminModel, office: Office) {
    val h = office.health; val now = System.currentTimeMillis(); val ok = !model.busy && model.asked == 0L
    if (h == null) { Row(Modifier.padding(top = 20.dp), Arrangement.spacedBy(20.dp), Alignment.CenterVertically) { Print(null, 104.dp, "Not checked yet"); Column(Modifier.weight(1f)) { Title("Not checked yet", 30); Words("The server checks itself every hour.", 16, 23, shade.soft, modifier = Modifier.padding(top = 6.dp)) } }; Main(if (model.asked > 0) "Asked" else "Check now", 24.dp, enabled = ok) { model.checkNow() }; return }
    val old = now - h.checked > 3 * 3_600_000; val fine = AREAS.map { !old && h.areas[it].isNullOrEmpty() }; val wrong = fine.count { !it }
    Row(Modifier.padding(top = 20.dp), Arrangement.spacedBy(20.dp), Alignment.CenterVertically) {
        Print(fine, 104.dp, if (wrong == 0) "All five checks are in order" else "A dark line stands for a check that needs you")
        Column(Modifier.weight(1f)) { Title(if (old) "The last check is old" else if (wrong == 0) "Everything is in order" else "${counted(wrong)} ${if (wrong == 1) "problem" else "problems"}", 30); if (old) Words("The server should check itself every hour.", 16, 23, shade.soft, modifier = Modifier.padding(top = 6.dp)) }
    }
    Gap(30)
    val good = listOf("Account rules" to "As approved", "Apps" to if (office.apps.isEmpty()) "None yet" else "${counted(office.apps.size)}, all as approved", "Backup" to if (h.backup > 0) "${dayName(h.backup, now)}, ${clock(h.backup)}" else "Never", "First passwords" to "Unused ones end after ${office.days} days", "Closed to the internet" to "Administration cannot be reached")
    Rows { good.forEachIndexed { i, (name, words) ->
        val bad = h.areas[AREAS[i]].orEmpty()
        if (bad.isEmpty()) Line(name, words) { Right("In order") } else Odd(name, bad.joinToString(". ") { it.replaceFirstChar(Char::uppercaseChar) })
        if (model.tip == 2 && i == 4) Tip(2, TIPS, "The server checks itself", "If something is wrong, a line of the print goes dark, and the row beside it says what.", 44.dp, next = model::nextTip, stop = model::noTips)
    } }
    Note(if (model.asked > 0) "Asked. The result appears here by itself." else "Checked ${since(h.checked, now)}, ${clock(h.checked)}.")
    Row(Modifier.padding(top = 8.dp), Arrangement.spacedBy(28.dp)) { Act("Back up now", enabled = ok, under = true) { model.backUp() }; Act("Check now", enabled = ok, under = true) { model.checkNow() } }
}
