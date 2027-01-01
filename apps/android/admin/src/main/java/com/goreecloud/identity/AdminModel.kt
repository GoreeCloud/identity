// SPDX-License-Identifier: Apache-2.0
package com.goreecloud.identity

import android.app.Application
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

internal enum class Tab(val label: String) { People("People"), Changes("Changes"), Health("Health") }
/** Away: the private network is missing. NotYou: somebody who is no administrator. */
internal enum class Phase { Setup, Locked, Inside, Away, NotYou }
internal enum class Setup { Welcome, SignIn, OtherPhone, Alerts, First }
internal sealed interface Page {
    data object Add : Page; data object AddApps : Page; data object Settings : Page; data object Labs : Page; data object Apps : Page; data object Runs : Page; data object Reports : Page; data object Address : Page
    /** The first password. Nothing takes it away by accident. */
    data object Given : Page; data object Large : Page
    data object Protected : Page
    data class One(val id: String) : Page
    data class Change(val id: String) : Page
    data class Protect(val id: String) : Page
    data class Over(val id: String) : Page
}
internal const val TIPS = 3
private const val IDLE = 30 * 60_000L

internal class AdminModel(app: Application) : AndroidViewModel(app) {
    private val home = app.office
    private val keeper get() = home.keeper
    private val choices get() = home.choices
    /** Android asks for the passkey in the window that is open. */
    var keys: (suspend (String) -> String)? = null

    var phase by mutableStateOf(Phase.Setup); private set
    var step by mutableStateOf(Setup.Welcome)
    var again by mutableStateOf(false); private set
    var server by mutableStateOf(choices.server); private set
    var busy by mutableStateOf(false); private set
    var looking by mutableStateOf(false); private set
    var problem by mutableStateOf<String?>(null)
    var notice by mutableStateOf<String?>(null)
    var seen by mutableStateOf<Office?>(null); private set
    var hello by mutableStateOf(keeper.hello); private set
    var tab by mutableStateOf(Tab.People); private set
    var pages by mutableStateOf<List<Page>>(emptyList()); private set
    var places by mutableStateOf<List<Place>?>(null); private set
    var tip by mutableIntStateOf(choices.tip); private set
    var alerts by mutableStateOf(choices.alerts); private set
    var names by mutableStateOf(choices.names); private set
    var glass by mutableStateOf(choices.glass); private set
    var labs by mutableStateOf(choices.labs); private set
    /** The new person, while the form is open. It stays when Android asks for the passkey in between. */
    var newcomer by mutableStateOf(Newcomer()); private set
    var checked by mutableStateOf(false); private set
    var handed by mutableStateOf<Handed?>(null); private set
    /** The movement of the doorway plays once. */
    var moves by mutableStateOf(false); private set
    /** Since when the server was asked for a backup, a check or an address. 0: nothing is asked. */
    var asked by mutableStateOf(0L); private set
    private var next: String? = null
    private var active by keeper::active
    val online: Boolean get() = keeper.open

    init { if (choices.ready) phase = if (keeper.open && System.currentTimeMillis() - active <= IDLE) Phase.Inside.also { seen = keeper.seen } else Phase.Locked.also { keeper.close() } }

    // --- Working --------------------------------------------------------------------------------------------------------
    private suspend fun <T> away(what: () -> T): T = withContext(Dispatchers.IO) { what() }
    /** One thing at a time. A step that needs a fresh passkey asks for it and then goes on by itself. */
    private fun work(what: suspend () -> Unit) {
        if (busy) return
        busy = true; problem = null; notice = null; active = System.currentTimeMillis()
        viewModelScope.launch {
            try { what() } catch (e: Trouble) { failed(e) } catch (e: kotlinx.coroutines.CancellationException) { throw e } catch (e: Exception) { failed(Trouble("invalid", "Something went wrong. Try again.", e)) }
            busy = false
            refresh(); follow()
        }
    }
    private suspend fun passkey() {
        val question = away { keeper.begin() }
        val answer = (keys ?: fail("cancelled", ""))(question.request)
        away { keeper.finish(question, answer) }
    }
    private suspend fun <T> act(what: Desk.() -> T): T = try { away { keeper.act(what) } } catch (e: Trouble) {
        if (e.code != "again" && e.code != "session") throw e
        passkey(); away { keeper.act(what) }
    }
    private fun refresh() { if (keeper.seen != null) seen = keeper.seen; hello = keeper.hello }
    private fun failed(e: Trouble) {
        when (e.code) {
            "cancelled" -> {} // The person closed Android's window. Nothing has changed.
            "away" -> { phase = Phase.Away }
            "stranger" -> { seen = null; pages = emptyList(); phase = Phase.NotYou }
            "session" -> lock()
            "half" -> { problem = e.message; look() }
            else -> problem = e.message
        }
    }
    private fun lock() {
        handed = null
        newcomer = Newcomer()
        keeper.close()
        seen = null
        places = null
        pages = emptyList()
        phase = if (choices.ready) Phase.Locked else Phase.Setup
        if (!choices.ready) step = Setup.SignIn
    }

    fun signIn() = work {
        passkey(); refresh()
        if (phase == Phase.Setup || !choices.ready) { phase = Phase.Setup; step = Setup.Alerts } else { phase = Phase.Inside }
    }
    fun look() {
        if (looking || !keeper.open) return
        looking = true
        viewModelScope.launch {
            try { away { keeper.look() }; if (phase == Phase.Away) phase = Phase.Inside } catch (e: Trouble) { if (e.code == "network") problem = e.message else failed(e) }
            looking = false; refresh(); follow()
        }
    }
    /** After "Without the private network": either look again, or show the door. */
    fun tryAgain() { problem = null; if (keeper.open) { phase = Phase.Inside; look() } else if (choices.ready) { phase = Phase.Locked; signIn() } else { phase = Phase.Setup; signIn() } }
    fun somebodyElse() { phase = if (choices.ready) Phase.Locked else Phase.Setup; step = Setup.SignIn; signIn() }

    // --- Setup ----------------------------------------------------------------------------------------------------------
    fun alertsChosen(on: Boolean) { choose(alerts = on); step = Setup.First }
    fun finishSetup(add: Boolean) { choices.ready = true; again = false; phase = Phase.Inside; tab = Tab.People; pages = emptyList(); if (add) add() }
    fun setupAgain() { again = true; pages = emptyList(); phase = Phase.Setup; step = Setup.Welcome }
    fun leaveSetup() { again = false; phase = Phase.Inside }
    fun address(text: String): String? {
        if (busy || looking) return "Wait until the current step finishes."
        val nextServer = try { serverOrigin(text).toString().removePrefix("https://") }
            catch (_: Trouble) { return "Enter the address of Identity Admin, for example identity-admin.example.org." }
        if (nextServer != server && (keeper.open || keeper.watching))
            return "Sign out before changing the server."
        choices.server = nextServer
        server = nextServer
        back()
        return null
    }

    // --- Where to ---------------------------------------------------------------------------------------------------------
    fun open(page: Page) { problem = null; notice = null; pages = pages + page; if (page is Page.One) whereIs(page.id) }
    fun show(to: Tab) { if (handed != null) return; problem = null; notice = null; pages = emptyList(); tab = to }
    fun back() {
        if (busy) return
        problem = null
        when (pages.lastOrNull()) {
            Page.Given -> return // "Done" ends it.
            Page.Add -> newcomer = Newcomer()
            Page.Protected -> return
            else -> {}
        }
        if (pages.isNotEmpty()) pages = pages.dropLast(1) else tab = Tab.People
    }
    private fun whereIs(id: String) { places = null; viewModelScope.launch { places = try { readPlaces(act { person(id) }) } catch (e: Trouble) { failed(e); emptyList() } } }

    // --- A new person --------------------------------------------------------------------------------------------------------
    fun add() { newcomer = Newcomer(); checked = false; open(Page.Add) }
    fun cancelAdd() { newcomer = Newcomer(); pages = emptyList(); problem = null }
    fun typed(n: Newcomer) {
        val people = seen?.people.orEmpty()
        newcomer = if (n.username != newcomer.username) n.copy(named = n.username.isNotEmpty()) else if (!n.named) n.copy(username = usernameFor(n.first, n.last, people)) else n
        problem = null
    }
    val wrong: Map<String, String> get() = if (checked) wrong(newcomer, seen?.people.orEmpty()) else emptyMap()
    fun goOn() {
        checked = true
        if (wrong.isNotEmpty()) return
        val offers = seen?.apps.orEmpty().filter { it.chosen }
        if (newcomer.apps.isEmpty()) newcomer = newcomer.copy(apps = offers.associate { it.name to "user" })
        open(Page.AddApps)
    }
    fun may(app: String, as_: String) { newcomer = newcomer.copy(apps = newcomer.apps + (app to as_)) }
    fun letIn() = work {
        val n = newcomer
        val got = try { act { act("add", "first" to n.first.trim(), "last" to n.last.trim(), "username" to n.username, "email" to n.email.trim().let { it.substringBefore('@') + "@" + it.substringAfter('@').lowercase() }, "apps" to JSONObject(n.apps)) } }
            catch (e: Trouble) { if (e.code == "taken") pages = pages - Page.AddApps; throw e }
        handOver(readHanded(got, Handed.Why.New))
        newcomer = Newcomer(); away { try { keeper.look() } catch (_: Trouble) { } }
    }
    private fun handOver(now: Handed) { handed = now; moves = true; pages = if (now.why == Handed.Why.Protected) listOf(Page.Protected) else listOf(Page.Given) }
    fun showPassword() { pages = listOf(Page.Given) }
    fun moved() { moves = false }
    /** The first password leaves the memory of the app. It cannot come back. */
    fun done() { handed = null; pages = emptyList(); tab = Tab.People; look() }

    // --- Looking after people ----------------------------------------------------------------------------------------------------
    fun person(id: String) = seen?.people?.find { it.id == id }
    fun change(id: String) = seen?.changes?.find { it.id == id }
    fun may(id: String, app: Offer, as_: String) = work { act { act("app", "id" to id, "app" to app.name, "as" to as_) }; away { keeper.look() } }
    fun lost(p: Person, key: WayIn) = work { act { act("lost", "id" to p.id, "passkey" to key.id) }; away { keeper.look() }; pages = emptyList(); notice = "${key.name} no longer works. ${p.first} is signed out everywhere." }
    fun signOut(p: Person) = work { act { act("sign-out", "id" to p.id) }; if (p.you) lock() else { away { keeper.look() }; pages = emptyList(); notice = "${p.first} is signed out everywhere." } }
    fun endPause(p: Person) = work { act { act("unpause", "id" to p.id) }; away { keeper.look() }; notice = "${p.first} can try again now." }
    fun startOver(p: Person) = work { handOver(readHanded(act { act("start-over", "id" to p.id, "sure" to true) }, Handed.Why.Over)); away { try { keeper.look() } catch (_: Trouble) { } } }
    fun known(c: Moment) = work { act { act("known", "change" to c.id) }; away { keeper.look() }; pages = emptyList(); tab = Tab.Changes }
    fun protect(c: Moment) = work { handOver(readHanded(act { act("protect", "change" to c.id, "sure" to true) }, Handed.Why.Protected)); away { try { keeper.look() } catch (_: Trouble) { } } }

    // --- What only the server itself can do -----------------------------------------------------------------------------------------
    private fun ask(what: String, done: String, vararg fields: Pair<String, Any>) = work {
        asked = act { act(what, *fields) }?.whole("asked") ?: return@work
        viewModelScope.launch {
            var answered = false
            for (i in 0 until 60) {
                delay(3000)
                val now = try { away { keeper.look() } } catch (_: Trouble) { null } ?: continue
                refresh()
                if ((now.health?.checked ?: 0) > asked) { answered = true; break }
            }
            asked = 0
            if (pages.isEmpty() || pages.last() == Page.Settings) notice = if (answered) done else "The server has not answered yet. Look again later."
        }
    }
    fun backUp() = ask("backup", "The backup is ready.")
    fun checkNow() = ask("check", "Checked just now.")
    fun reportsTo(email: String) { ask("contact", "Problem reports go there now.", "email" to email.trim()); back(); if (pages.lastOrNull() == Page.Reports) pages = pages.dropLast(1) }

    // --- Settings --------------------------------------------------------------------------------------------------------------------
    fun choose(alerts: Boolean = this.alerts, names: Boolean = this.names, glass: Boolean = this.glass) {
        this.alerts = alerts; this.glass = glass
        choices.alerts = alerts; choices.glass = glass
        if (this.names != names) { this.names = names; choices.names = names; viewModelScope.launch(Dispatchers.IO) { Widgets.draw(home) } }
    }
    fun labs(now: Labs) { labs = now; choices.labs = now }
    fun nextTip() { tip += 1; choices.tip = tip; if (tip < TIPS) show(Tab.entries[tip]) }
    fun noTips() { tip = TIPS; choices.tip = tip }
    fun tipsAgain() { tip = 0; choices.tip = 0; show(Tab.People) }
    fun leave() = work {
        away { keeper.signOut() }
        choices.ready = false
        again = false
        lock()
    }

    // --- Coming and going ---------------------------------------------------------------------------------------------------------------
    fun touched() { active = System.currentTimeMillis() }
    fun here() {
        if (phase == Phase.Inside && System.currentTimeMillis() - active > IDLE) lock()
        else if (phase == Phase.Inside && handed == null && pages.isEmpty() && !busy) look()
        touched()
    }
    /** While the app is open: the door closes by itself, also in front of somebody who only looks. */
    fun tick() { if (phase == Phase.Inside && !busy && System.currentTimeMillis() - active > IDLE) lock() }
    fun go(place: String) { next = place; if (phase == Phase.Inside && !busy && !looking) follow() }
    private fun follow() {
        if (phase != Phase.Inside || handed != null || seen == null) return
        val (where, id) = next?.split('=', limit = 2)?.let { it[0] to it.getOrElse(1) { "" } } ?: return
        next = null
        when (where) {
            "changes" -> show(Tab.Changes)
            "health" -> show(Tab.Health)
            "change" -> { show(Tab.Changes); if (change(id) != null) open(Page.Change(id)) }
            else -> show(Tab.People)
        }
    }
}
