// SPDX-License-Identifier: Apache-2.0
package com.goreecloud.identity

import android.Manifest
import android.app.Application
import android.app.KeyguardManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.Settings
import com.goreecloud.ui.material3.GoreeScreenshots
import java.net.URI
import kotlin.concurrent.thread

class IdentityApp : Application() {
    /** This app shows how somebody signs in, so screenshots start blocked. The person decides in the settings. */
    lateinit var screenshots: GoreeScreenshots private set
    internal lateinit var choices: Choices private set
    internal lateinit var keeper: Keeper
    override fun onCreate() {
        super.onCreate()
        screenshots = GoreeScreenshots.install(this)
        choices = Choices(this)
        keeper = Keeper(this, PhoneHttp(), KeystoreVault(this), choices)
    }
}
internal val Context.identity: IdentityApp get() = applicationContext as IdentityApp

/** The one place that holds the sign-in and what was seen last: for the screens, the alerts and the widgets. */
internal class Keeper(private val app: IdentityApp, private val http: Http, private val vault: Vault, private val choices: Choices) {
    val signIn = SignIn(http)
    private var provider: Provider? = null
    @Volatile private var tokens: Tokens? = vault.session?.let { Tokens(signIn, null, it, { s -> vault.session = s }) }
    @Volatile var seen: Seen? = vault.seen?.let { try { readSeen(parseObject(it)) } catch (_: Exception) { null } }
        private set
    @Volatile var photo: Photo? = vault.photo?.let(Photo::load); private set
    val signedIn: Boolean get() = tokens != null
    val server: String? get() = tokens?.held?.origin?.removePrefix("https://")
    private fun door() = Door(http, tokens ?: fail("session", "You are signed out. Sign in again."))

    /** The address of Identity's own page for this step. Not for the main thread. */
    fun leave(origin: URI?, step: Step, then: String = ""): String {
        val at = tokens?.provider() ?: signIn.discover(origin ?: fail("invalid", "Enter the address of your GoreeCloud, for example identity.example.org.")).also { provider = it }
        val (address, pending) = signIn.begin(at, step, then)
        vault.pending = pending
        return address
    }
    fun arrive(answer: String): Arrival {
        val pending = vault.pending
        vault.pending = null // An answer counts once.
        val held = tokens
        val at = held?.provider() ?: provider ?: signIn.discover(URI(pending?.origin ?: fail("refused", "This sign-in was not started here, or it took too long. Start again.")))
        val arrival = signIn.complete(at, pending, answer, held?.held)
        if (held != null) held.take(arrival.session) else {
            vault.session = arrival.session
            tokens = Tokens(signIn, at, arrival.session, { s -> vault.session = s })
            Watch.begin(app)
        }
        return arrival
    }
    /** Asks the server and keeps the answer. Not for the main thread. */
    @Synchronized fun look(first: Boolean = false): Seen = checking {
        val text = door().look()
        val now = readSeen(text)
        vault.seen = text.toString()
        // Without the photo everything else still works.
        if (now.me.photo != (photo?.at ?: 0)) try { put(if (now.me.photo == 0L) null else Photo(now.me.photo, door().photo())) } catch (e: Trouble) { if (e.code == "session") throw e }
        seen = now
        // What was there before this phone was signed in waits in the app. It is no news.
        if (first) choices.told = now.open.map { it.id }.toSet()
        Alerts.show(app, now)
        Widgets.draw(app)
        now
    }
    fun <T> act(what: Door.() -> T): T = checking { door().what() }
    private fun <T> checking(what: () -> T): T = try { what() } catch (e: Trouble) { if (e.code == "session") forget(); throw e }

    private fun put(next: Photo?) { vault.photo = next?.save(); photo = next }
    private fun forget() {
        tokens = null; seen = null; put(null)
        vault.session = null; vault.pending = null; vault.seen = null
        choices.told = emptySet()
        Watch.end(app); Alerts.clear(app); Widgets.draw(app)
    }
    fun signOut() { val held = tokens; if (held != null) held.end(::forget) else forget() }
}

/** Looks now and then, also when the app is closed. Android decides about the exact minute. */
class Watch : JobService() {
    override fun onStartJob(job: JobParameters): Boolean {
        if (!identity.keeper.signedIn) return false
        thread { try { identity.keeper.look() } catch (_: Trouble) { Widgets.draw(applicationContext) } finally { jobFinished(job, false) } }
        return true
    }
    override fun onStopJob(job: JobParameters) = true
    companion object {
        private const val ID = 1
        fun begin(context: Context) {
            context.getSystemService(JobScheduler::class.java).schedule(JobInfo.Builder(ID, ComponentName(context, Watch::class.java))
                .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY).setPeriodic(JobInfo.getMinPeriodMillis()).setPersisted(true).build())
        }
        fun end(context: Context) = context.getSystemService(JobScheduler::class.java).cancel(ID)
    }
}

/** "Your account changed. Was this you?" The lock screen shows only the first sentence, whatever the phone allows there. */
internal object Alerts {
    private const val CHANNEL = "changes"
    fun allowed(context: Context) = Build.VERSION.SDK_INT < 33 || context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED
    private fun manager(context: Context) = context.getSystemService(NotificationManager::class.java)

    fun show(context: Context, seen: Seen) {
        val choices = context.identity.choices
        val open = seen.open
        val manager = manager(context)
        manager.activeNotifications.filter { n -> open.none { it.id == n.tag } }.forEach { manager.cancel(it.tag, it.id) }
        val news = open.filter { it.id !in choices.told }
        choices.told = open.map { it.id }.toSet()
        if (!choices.alerts || !allowed(context)) return
        manager.createNotificationChannel(NotificationChannel(CHANNEL, "Changes to your account", NotificationManager.IMPORTANCE_HIGH).apply { lockscreenVisibility = Notification.VISIBILITY_PRIVATE })
        for (one in news) manager.notify(one.id, 1, notice(context, one))
    }
    /** Many phones show everything on the lock screen. There, an alert never says what changed unless the person allows details. */
    private fun mayName(context: Context) = context.identity.choices.details || context.getSystemService(KeyguardManager::class.java).isDeviceSecure &&
        try { Settings.Secure.getInt(context.contentResolver, "lock_screen_allow_private_notifications", 1) == 0 } catch (_: RuntimeException) { false }
    internal fun notice(context: Context, one: Change): Notification {
        fun base(text: String) = Notification.Builder(context, CHANNEL).setSmallIcon(R.drawable.status).setColor(0xFF0B7A5C.toInt())
            .setContentTitle("Your account changed").setContentText(text).setCategory(Notification.CATEGORY_STATUS)
        val open = Go.to(context, "question=${one.id}")
        if (!mayName(context)) return base("Open it to see what. Was this you?").setContentIntent(open).setAutoCancel(true).setVisibility(Notification.VISIBILITY_PUBLIC).setWhen(one.at).setShowWhen(true).build()
        // From Android 12 on, the answer needs an unlocked phone.
        fun answer(text: String, intent: PendingIntent) = Notification.Action.Builder(null, text, intent).apply { if (Build.VERSION.SDK_INT >= 31) setAuthenticationRequired(true) }.build()
        val builder = base("${title(one)}. Was this you?").setContentIntent(open).setAutoCancel(true).setVisibility(Notification.VISIBILITY_PRIVATE)
            .setPublicVersion(base("Unlock your phone to see what.").build()).setWhen(one.at).setShowWhen(true)
        // Before Android 12, a button on the lock screen would work without unlocking.
        if (Build.VERSION.SDK_INT >= 31) builder.addAction(answer("It was me", Said.mine(context, one.id)))
        return builder.addAction(answer("Not me", Go.to(context, "not-me=${one.id}"))).build()
    }
    fun clear(context: Context) = manager(context).cancelAll()
}

/** Ways into the app: to a page, or to a question. */
internal object Go {
    const val PLACE = "place"
    fun intent(context: Context, place: String): Intent = Intent(context, IdentityActivity::class.java).setAction("open").setData(Uri.parse("identity-place:$place"))
        .putExtra(PLACE, place).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    fun to(context: Context, place: String): PendingIntent = PendingIntent.getActivity(context, 0, intent(context, place), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
}

/** "It was me", from an alert or a widget. "Not me" always opens the app, because it asks for a fresh proof. */
class Said : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val id = intent.data?.schemeSpecificPart ?: return
        val pending = goAsync()
        thread {
            try {
                context.identity.keeper.act { itWasMe(id) }
                context.identity.keeper.look()
            } catch (_: Trouble) { Widgets.draw(context, note = "No connection. Try again") } finally { pending.finish() }
        }
    }
    internal companion object {
        fun mine(context: Context, id: String): PendingIntent = PendingIntent.getBroadcast(context, 0, Intent(context, Said::class.java).setData(Uri.fromParts("identity-change", id, null)),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
    }
}
