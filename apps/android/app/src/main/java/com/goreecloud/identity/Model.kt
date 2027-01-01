// SPDX-License-Identifier: Apache-2.0
package com.goreecloud.identity

import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.ImageBitmap
import android.net.Uri
import android.graphics.BitmapFactory
import android.graphics.Bitmap
import android.app.Application
import android.app.KeyguardManager
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import java.net.URI
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

internal enum class Tab(val label: String) { You("You"), Devices("Devices"), Changes("Changes") }
internal enum class Phase { Setup, Locked, Inside }
internal sealed interface Page {
    data object Settings : Page
    data object Place : Page; data object Lost : Page; data object Labs : Page
    data class Remove(val id: String) : Page
    data class Question(val id: String) : Page
    data class Secured(val title: String, val removed: String?, val told: Boolean) : Page
}
internal const val TIPS = 3
/** The steps of the first start. */
internal object Setup { const val WELCOME = 0; const val ADDRESS = 1; const val SIGN_IN = 2; const val OTHER_PHONE = 3; const val ALERTS = 4; const val READY = 5 }
private const val LOCK_AFTER = 30_000L

internal class IdentityModel(app: Application) : AndroidViewModel(app) {
    private val home = app.identity
    private val keeper get() = home.keeper
    private val choices get() = home.choices

    var phase by mutableStateOf(Phase.Setup); private set
    var step by mutableIntStateOf(Setup.WELCOME)
    var address by mutableStateOf(choices.server)
    /** Null while nobody has looked, otherwise what answers there. */
    var found by mutableStateOf<Boolean?>(null); private set
    var busy by mutableStateOf(false); private set
    /** Looking again does not stop anybody from pressing something. */
    var looking by mutableStateOf(false); private set
    /** A sentence for the person. It goes away when something else happens. */
    var problem by mutableStateOf<String?>(null)
    var notice by mutableStateOf<String?>(null)
    var seen by mutableStateOf<Seen?>(null); private set
    var photo by mutableStateOf<ImageBitmap?>(null); private set
    /** A picture that the person chose and that has no place yet. It is only in memory. */
    var chosen by mutableStateOf<Bitmap?>(null); private set
    var online by mutableStateOf(true); private set
    var tab by mutableStateOf(Tab.You)
    var pages by mutableStateOf<List<Page>>(emptyList()); private set
    /** The browser has to open this. */
    var outside by mutableStateOf<String?>(null)
    var tip by mutableIntStateOf(choices.tip); private set
    var again by mutableStateOf(false); private set
    /** Somebody has just signed in, and Identity's own movement has not been shown yet. */
    var met by mutableStateOf(false); private set
    /** Signed out here, by the person's own wish. */
    var parted by mutableStateOf(false); private set
    var alerts by mutableStateOf(choices.alerts); private set
    var lock by mutableStateOf(choices.lock); private set
    var details by mutableStateOf(choices.details); private set
    var glass by mutableStateOf(choices.glass); private set
    var labs by mutableStateOf(choices.labs); private set
    val server: String get() = keeper.server.orEmpty()
    val canLock: Boolean get() = home.getSystemService(KeyguardManager::class.java).isDeviceSecure
    private var left = 0L
    private var abroad = false
    private var next: String? = null

    init {
        refresh()
        if (keeper.signedIn) phase = if (choices.lock && canLock) Phase.Locked else Phase.Inside
        if (keeper.signedIn && !choices.ready) { phase = Phase.Setup; step = Setup.ALERTS }
        if (phase == Phase.Inside) look()
    }

    private var shown: Photo? = null
    private fun refresh() {
        seen = keeper.seen
        val now = keeper.photo
        if (now !== shown) { shown = now; photo = now?.let { BitmapFactory.decodeByteArray(it.bytes, 0, it.bytes.size)?.asImageBitmap() } }
    }

    // --- Working -------------------------------------------------------------------------------------------------
    private fun <T> work(what: () -> T, wrong: (Trouble) -> Boolean = { false }, then: (T) -> Unit) {
        if (busy) return
        busy = true; problem = null
        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) { runCatching(what) }
            busy = false
            result.onSuccess(then).onFailure { e ->
                val trouble = e as? Trouble ?: Trouble("invalid", "Something went wrong. Try again.", e)
                if (!wrong(trouble)) failed(trouble)
            }
            refresh()
        }
    }
    private fun failed(e: Trouble) {
        problem = e.message
        when (e.code) {
            "session" -> { phase = Phase.Setup; step = Setup.SIGN_IN; pages = emptyList(); address = choices.server }
            "network" -> if (phase == Phase.Inside) online = false
        }
    }
    fun look() {
        if (looking || busy) return
        looking = true
        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) { runCatching { keeper.look() } }
            looking = false
            refresh()
            result.onSuccess { online = true }.onFailure { e -> if ((e as? Trouble)?.code == "network") online = false else failed(e as? Trouble ?: Trouble("invalid", "Something went wrong. Try again.", e)) }
            follow()
        }
    }

    // --- Setup and signing in -------------------------------------------------------------------------------------
    fun typed(text: String) { address = text; found = null; problem = null }
    fun check() = work({ val origin = serverOrigin(address); keeper.signIn.discover(origin); origin }) { origin -> found = true; address = origin.toString().removePrefix("https://"); choices.server = address; step = Setup.SIGN_IN }
    /** Opens Identity's own page in the browser. */
    fun leave(what: Step, then: String = "") = work({ keeper.leave(if (keeper.signedIn) null else serverOrigin(address), what, then) }) { abroad = true; outside = it }
    fun noBrowser() { abroad = false; problem = "This phone has no browser. Identity needs one to sign you in." }
    fun arrive(answer: String) {
        val inside = keeper.signedIn
        abroad = false
        work({ val a = keeper.arrive(answer); keeper.look(!inside); a }) { a ->
            online = true; parted = false; met = !inside
            if (!inside) { if (choices.ready) enter() else { phase = Phase.Setup; step = Setup.ALERTS } } else {
                phase = Phase.Inside
                if (a.done && a.then.isEmpty()) notice = "Done."
                val (wish, id) = a.then.split(':', limit = 2).let { it[0] to it.getOrElse(1) { "" } }
                if (wish == "not-me") notMe(id) else if (wish == "remove") remove(id)
            }
        }
    }
    private fun enter() { phase = Phase.Inside; pages = emptyList(); follow() }
    fun alertsChosen(on: Boolean) { choose(alerts = on); step = Setup.READY }
    fun finishSetup() { choices.ready = true; again = false; tab = Tab.You; enter() }
    fun setupAgain() { again = true; pages = emptyList(); phase = Phase.Setup; step = Setup.WELCOME }
    fun leaveSetup() { again = false; phase = Phase.Inside }

    // --- Inside ----------------------------------------------------------------------------------------------------
    fun open(page: Page) { problem = null; notice = null; pages = pages + page }
    fun show(to: Tab) { problem = null; notice = null; pages = emptyList(); tab = to }
    fun back() { problem = null; if (pages.lastOrNull() == Page.Place) chosen = null; if (pages.isNotEmpty()) pages = pages.dropLast(1) else tab = Tab.You }
    fun change(id: String) = seen?.changes?.find { it.id == id }
    fun itWasMe(id: String) = work({ keeper.act { itWasMe(id) }; keeper.look() }) { online = true; if (pages.lastOrNull() == Page.Question(id)) back() }
    /** What was added goes, everybody else is signed out, and the administrator has to look at it. */
    fun notMe(id: String) {
        val one = change(id)
        work({ val removed = keeper.act { notMe(id) }; keeper.look(); removed }, { e -> prove(e, "not-me:$id") }) { removed ->
            online = true
            pages = listOf(Page.Secured("Nobody else is in now", if (removed) one?.about?.ifEmpty { "without a name" } else null, true))
        }
    }
    fun remove(id: String) {
        val name = seen?.me?.passkeys?.find { it.id == id }?.name
        work({ keeper.act { removePasskey(id) }; keeper.look() }, { e -> prove(e, "remove:$id") }) { online = true; pages = emptyList(); notice = "Removed: ${name ?: "the passkey"}. Every other device is signed out." }
    }
    /** Whoever holds this phone for a moment must not be able to do this. */
    private fun prove(e: Trouble, then: String): Boolean { if (e.code != "again") return false; busy = false; leave(Step.Prove, then); return true }
    /** The phone's own picture chooser opens. That is no reason to lock. */
    fun choosing() { abroad = true; problem = null; notice = null }
    fun chose(picture: Uri?) { abroad = false; if (picture != null) work({ openPicture(home, picture) }) { chosen = it; open(Page.Place) } }
    fun usePhoto(at: Placing) { val picture = chosen ?: return; work({ val made = cut(picture, at); keeper.act { keepPhoto(made) }; keeper.look() }) { online = true; back(); notice = "Your new photo is saved." } }
    fun removePhoto() = work({ keeper.act { removePhoto() }; keeper.look() }) { online = true; notice = "Your photo is removed." }
    fun signOut(place: Place) = work({ keeper.act { signOut(place.id) }; keeper.look() }) { online = true; notice = "Signed out: ${place.title}." }
    fun signOutOthers() = work({ keeper.act { signOutOthers() }; keeper.look() }) { online = true; pages = emptyList(); notice = "Every other device is signed out." }
    fun signOutHere() = work({ keeper.signOut() }) { phase = Phase.Setup; step = Setup.SIGN_IN; pages = emptyList(); online = true; address = choices.server; parted = true; met = false }
    fun greeted() { met = false }

    fun choose(alerts: Boolean = this.alerts, lock: Boolean = this.lock, details: Boolean = this.details, glass: Boolean = this.glass) {
        this.alerts = alerts; this.lock = lock; this.details = details; this.glass = glass
        choices.alerts = alerts; choices.lock = lock; choices.glass = glass
        if (choices.details != details) { choices.details = details; viewModelScope.launch(Dispatchers.IO) { Widgets.draw(home) } }
    }
    fun labs(now: Labs) { labs = now; choices.labs = now }
    fun nextTip() { tip = tip + 1; choices.tip = tip; if (tip < TIPS) show(Tab.entries[tip]) }
    fun noTips() { tip = TIPS; choices.tip = tip }
    fun tipsAgain() { tip = 0; choices.tip = 0; show(Tab.You) }

    // --- Coming and going ---------------------------------------------------------------------------------------------
    fun away() { left = System.currentTimeMillis() }
    fun here() {
        if (phase == Phase.Inside && lock && canLock && !abroad && left != 0L && System.currentTimeMillis() - left > LOCK_AFTER) phase = Phase.Locked
        else if (phase == Phase.Inside && left != 0L) look()
        left = 0
    }
    fun unlocked() { if (phase == Phase.Locked) { phase = Phase.Inside; look() } }
    /** From an alert or a widget. It waits until the app is open and knows the change. */
    fun go(place: String) { next = place; if (phase == Phase.Inside && !busy && !looking) follow() }
    private fun follow() {
        val (where, id) = next?.split('=', limit = 2)?.let { it[0] to it.getOrElse(1) { "" } } ?: return
        if (phase != Phase.Inside) return
        next = null
        when (where) {
            "changes" -> show(Tab.Changes)
            "question", "not-me" -> { show(Tab.Changes); if (change(id) != null) open(Page.Question(id)) }
            else -> show(Tab.You)
        }
    }
}
