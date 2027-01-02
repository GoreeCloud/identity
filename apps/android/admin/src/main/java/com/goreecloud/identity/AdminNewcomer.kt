// SPDX-License-Identifier: Apache-2.0
package com.goreecloud.identity

import androidx.compose.foundation.layout.*
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

// Letting somebody in: who, what they may use, and the first password, shown once.

@Composable internal fun Add(model: AdminModel) = Sheet {
    val n = model.newcomer; val wrong = model.wrong; val words = KeyboardCapitalization.Words
    CancelBar(model::cancelAdd, model::back); Title("Who comes in?", 36, 14.dp); Lead("Family or a friend. They choose their own password later."); Said(model)
    Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        Field("First name", n.first, { model.typed(n.copy(first = it)) }, Modifier.weight(1f), wrong = wrong["first"], caps = words); Field("Last name", n.last, { model.typed(n.copy(last = it)) }, Modifier.weight(1f), wrong = wrong["last"], caps = words)
    }
    Field("Username", n.username, { t -> model.typed(n.copy(username = t.lowercase().filter { it in 'a'..'z' || it in '0'..'9' || it == '-' })) }, hint = if (n.named) "Small letters, digits and hyphens" else "Made from the first name. You can change it", wrong = wrong["username"], type = KeyboardType.Ascii)
    Field("Email address", n.email, { model.typed(n.copy(email = it.trim())) }, hint = "For a new start if they lose everything", wrong = wrong["email"], type = KeyboardType.Email, last = true, done = model::goOn)
    Push(); Main("Go on", 20.dp) { model.goOn() }
}
/** Apps that ask Identity who somebody is, but decide themselves who may use them. */
internal val OWN_LIST = setOf("search-web", "dav-admin", "dav-connect-android", "mesh-claude", "aimesh-android")
@Composable internal fun AddApps(model: AdminModel, office: Office) = Sheet {
    val n = model.newcomer; val first = n.first.trim(); val chosen = office.apps.filter { it.chosen }
    CancelBar(model::cancelAdd, model::back); Centered(6.dp) { Doorway(170.dp, "A place is open in the doorway", it, middle = Middle.Open) }
    Title(if (chosen.isEmpty()) "Let $first in?" else "What may $first use?", 34, 24.dp); Said(model); Gap(22)
    if (chosen.isNotEmpty()) Rows { for (app in chosen) Chosen(app, n.apps[app.name].orEmpty(), !model.busy) { model.may(app.name, it) } }
    val all = office.apps.filter { !it.chosen && it.client !in OWN_LIST }.map { it.title }; val lists = office.apps.filter { it.client in OWN_LIST }.map { it.title }
    Note(listOfNotNull(if (all.isEmpty()) null else "Everyone with an account can use ${listed(all)}.", if (lists.isEmpty()) null else "${listed(lists)} ${if (lists.size == 1) "keeps its" else "keep their"} own list of people.").joinToString(" "))
    Push(); Main(if (model.busy) "One moment" else "Let $first in", 20.dp, enabled = !model.busy) { model.letIn() }
}
@Composable private fun Three(label: String, value: String, secret: Boolean = false) {
    Column(Modifier.fillMaxWidth().padding(vertical = 11.dp).semantics(mergeDescendants = true) {}) {
        Words(label, 15, 22, shade.soft); if (secret) Text(value, color = shade.ink, fontSize = 20.sp, lineHeight = 32.sp, fontWeight = Half, fontFamily = FontFamily.Monospace) else Words(value, weight = Half)
    }
    Rule()
}
@Composable internal fun Given(model: AdminModel, doors: Doors) = Sheet {
    val h = model.handed ?: return@Sheet; val now = System.currentTimeMillis(); var copied by remember { mutableStateOf(false) }
    when (h.why) {
        Handed.Why.New -> Centered(24.dp) { Coming(170.dp, "${h.first} stands in the doorway, and everybody makes room", it, model.moves, model::moved) }
        else -> Centered(24.dp) { Doorway(170.dp, "A closed doorway. The new password opens it", it, middle = Middle.Shut) }
    }
    Title(if (h.why == Handed.Why.New) "${h.first}’s ${h.why.heading}" else "${h.first}’s new first password", 34, 26.dp); Lead("Give ${h.first} these three things yourself. The password is shown only now."); Gap(22)
    Rows { Three("Address", h.address); Three("Username", h.username); Three("First password", h.word, true) }
    Row(Modifier.padding(top = 20.dp), Arrangement.spacedBy(12.dp)) {
        Box(Modifier.weight(1f)) { Quiet("Show it large", 0.dp) { model.open(Page.Large) } }
        Box(Modifier.weight(1f)) { Quiet(if (copied) "Copied" else "Copy all", 0.dp) { doors.copy(slip(h, now)); copied = true } }
    }
    Note("It ends ${until(h.ends, now).replaceFirst(", ", " at ")} if ${h.first} does not use it. Then you can make a new one.", 14.dp); Push(); Main("Done", 20.dp) { model.done() }
}
/** The same three things as text, for the clipboard. */
internal fun slip(h: Handed, now: Long) = "Open https://${h.address}/\nUsername: ${h.username}\nFirst password: ${h.word}\nIt ends ${until(h.ends, now)}."
@Composable internal fun Large(model: AdminModel) = Sheet {
    val h = model.handed ?: return@Sheet; val s = shade
    BackBar { model.back() }; Push(); Words("Open on your own phone", color = s.soft); Words(h.address, 30, 40, weight = FontWeight(650)); Gap(30); Words("Username", color = s.soft); Words(h.username, 46, 58, weight = FontWeight(650)); Gap(30)
    Words("First password", color = s.soft)
    // Two groups on a line, so that a line never breaks inside of one.
    val rows = h.word.split('-').chunked(2); val shown = rows.mapIndexed { i, r -> r.joinToString("-") + if (i < rows.size - 1) "-" else "" }.joinToString("\n")
    Text(shown, Modifier.semantics { contentDescription = "First password: " + h.word.toList().joinToString(" ") }, color = s.main, fontSize = 44.sp, lineHeight = 58.sp, fontWeight = FontWeight(650), fontFamily = FontFamily.Monospace)
    Push(); Note("Hold your phone so that ${h.first} can read it. Screenshots are always off here.")
}
