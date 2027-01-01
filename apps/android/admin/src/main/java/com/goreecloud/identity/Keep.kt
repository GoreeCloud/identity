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
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.provider.Settings
import com.goreecloud.identity.admin.BuildConfig
import com.goreecloud.identity.admin.R
import com.goreecloud.ui.material3.GoreeScreenshots
import java.net.URI
import kotlin.concurrent.thread
import org.json.JSONObject

class AdminApp : Application() {
    /** This app shows how people sign in, so screenshots start blocked. A first password can never be in one. */
    lateinit var screenshots: GoreeScreenshots private set
    internal lateinit var choices: Choices private set
    internal lateinit var keeper: Keeper
    /** Only the made-up example answers for a passkey itself. */
    internal var keys: (suspend (String) -> String)? = null
    override fun onCreate() {
        super.onCreate()
        screenshots = GoreeScreenshots.install(this)
        choices = Choices(this)
        keeper = Keeper(this, PhoneHttp(), SealedVault(this), choices)
    }
}
internal val Context.office: AdminApp get() = applicationContext as AdminApp

/** What stays on the phone, encrypted: who uses this app, the key that can only ask for news, and the last news. No sign-in, no password. */
internal interface Vault {
    var hello: String?
    var key: String?
    var news: String?
}
internal class SealedVault(context: Context) : Vault {
    private val sealed = Sealed(context, "admin", "identity-admin")
    override var hello: String? get() = sealed.read("hello"); set(value) = sealed.write("hello", value)
    override var key: String? get() = sealed.read("key"); set(value) = sealed.write("key", value)
    override var news: String? get() = sealed.read("news"); set(value) = sealed.write("news", value)
}

/** Choices of the person. Nothing here is secret. */
internal class Choices(context: Context) {
    private val store = context.getSharedPreferences("choices", Context.MODE_PRIVATE)
    private fun flag(name: String, usual: Boolean) = store.getBoolean(name, usual)
    private fun keep(name: String, value: Boolean) = store.edit().putBoolean(name, value).apply()
    private fun some(name: String) = store.getStringSet(name, emptySet()).orEmpty().toSet()
    /** The address of Identity Admin. */
    var server: String get() = store.getString("server", null) ?: BuildConfig.DEFAULT_SERVER
        set(value) = store.edit().putString("server", value).apply()
    var alerts: Boolean get() = flag("alerts", false); set(value) = keep("alerts", value)
    /** Off: a widget or an alert says only that there is something, never who. */
    var names: Boolean get() = flag("names", false); set(value) = keep("names", value)
    var glass: Boolean get() = flag("glass", true); set(value) = keep("glass", value)
    var labs: Labs get() = Labs(ideas, flag("labs-tell", true), some("labs-known"), some("labs-on"))
        set(value) = store.edit().putBoolean("labs-tell", value.tell).putStringSet("labs-known", value.known).putStringSet("labs-on", value.on).apply()
    var ideas = IDEAS
    var ready: Boolean get() = flag("ready", false); set(value) = keep("ready", value)
    var tip: Int get() = store.getInt("tip", 0); set(value) = store.edit().putInt("tip", value).apply()
    /** Changes for which this phone already gave an alert. */
    var told: Set<String> get() = some("told"); set(value) = store.edit().putStringSet("told", value).apply()
}

/** The one place that holds the sign-in, which is only in memory, and the news. */
internal class Keeper(private val app: AdminApp, private val http: Http, private val vault: Vault, private val choices: Choices, private val clock: () -> Long = System::currentTimeMillis) {
    private val entry = Entry(http)
    @Volatile private var sitting: Sitting? = null
    @Volatile var seen: Office? = null; private set
    @Volatile var news: News? = vault.news?.let { try { readNews(parseObject(it)) } catch (_: Exception) { null } }; private set
    /** Whom the closed door greets. Null while nobody has signed in here. */
    @Volatile var hello: String? = vault.hello; private set
    /** When somebody last used the app. */
    @Volatile var active = clock()
    /** Whether the door is open. The server closes it too, and its word counts. */
    val open: Boolean get() = sitting != null
    val watching: Boolean get() = vault.key != null
    private fun admin(): URI = serverOrigin(choices.server)

    fun begin(): Question = entry.begin(admin())
    /** Not for the main thread. An earlier sign-in ends as soon as the new one is there. */
    @Synchronized fun finish(question: Question, answer: String) {
        val now = entry.finish(admin(), question, answer); val before = sitting
        sitting = now
        look()
        // Bind alerts to the administrator who just signed in, even after an account switch.
        val previous = vault.key.orEmpty()
        vault.key = null
        try { watch(previous) } catch (_: Trouble) { } // Without it only the widgets and alerts stay silent.
        if (before != null) entry.leave(before)
    }
    fun <T> act(what: Desk.() -> T): T {
        val here = sitting ?: fail("session", "Sign in again.")
        return try { Desk(http, here).what() } catch (e: Trouble) { if (e.code == "session" || e.code == "stranger") close(); throw e }
    }
    @Synchronized fun look(): Office {
        val now = readOffice(act { everything() })
        seen = now
        val first = now.me?.first
        if (first != null && first != hello) { hello = first; vault.hello = first }
        take(fromOffice(now), quiet = true)
        return now
    }
    /** Forgets the open sign-in here. The server ends it by itself. */
    fun close() { sitting = null; seen = null }

    private fun watch(previous: String) {
        val key = act { act("watch", "key" to previous) }?.text("key")?.takeIf { it.length == 43 } ?: return
        vault.key = key
        Watch.begin(app)
    }
    /** Asks for news with the key that can do nothing else. Not for the main thread. */
    @Synchronized fun hear() {
        val key = vault.key ?: return
        val o = try { Desk.news(http, admin(), key) } catch (e: Trouble) {
            // The key ended on the server. The next sign-in gets a new one.
            if (e.code == "session" || e.code == "stranger") { vault.key = null; Watch.end(app); Widgets.draw(app) }
            throw e
        }
        vault.news = o.toString()
        take(readNews(o), quiet = false)
    }
    private fun take(now: News, quiet: Boolean) {
        news = now
        // Whoever looks at the app needs no alert about the same thing.
        if (quiet) { choices.told = choices.told + now.changes.map { it.id }; Alerts.tidy(app, now); vault.news = save(now).toString() } else Alerts.show(app, now)
        Widgets.draw(app)
    }
    private fun fromOffice(o: Office) = News(clock(), o.people.map { it.state }, o.open.map { Hint(it.id, it.at, it.kind, o.first(it), it.by, it.newDevice, it.newAddress, it.mine) },
        o.health?.checked ?: 0, o.health?.backup ?: 0, o.health?.areas.orEmpty().filterValues { it.isNotEmpty() }.keys.toList(), o.health != null)
    private fun save(n: News) = JSONObject().put("now", n.at).put("people", org.json.JSONArray(n.people.map { JSONObject().put("first", it.first).put("passkeys", it.passkeys).put("codes", it.codes).put("password", it.password).put("setup", it.setup).put("ended", it.ended).put("paused", it.paused).put("closed", it.closed) }))
        .put("changes", org.json.JSONArray(n.changes.map { JSONObject().put("id", it.id).put("at", it.at).put("kind", it.kind).put("first", it.first).put("by", it.by).put("newDevice", it.newDevice).put("newAddress", it.newAddress).put("mine", it.mine) }))
        .put("health", if (n.health) JSONObject().put("checked", n.checked).put("backup", n.backup).put("wrong", org.json.JSONArray(n.wrong)) else JSONObject.NULL)

    /** Everything about this administrator leaves the phone. */
    @Synchronized fun signOut() {
        val here = sitting; val key = vault.key; val at = try { admin() } catch (_: Trouble) { null }
        close()
        vault.key = null; vault.news = null; vault.hello = null; news = null; hello = null; choices.told = emptySet()
        Watch.end(app); Alerts.clear(app); Widgets.draw(app)
        if (key != null && at != null) Desk.unwatch(http, at, key)
        if (here != null) entry.leave(here)
    }
}

/** Asks for news now and then, also when the app is closed. Android decides about the exact minute. */
class Watch : JobService() {
    override fun onStartJob(job: JobParameters): Boolean {
        if (!office.keeper.watching) return false
        thread { try { office.keeper.hear() } catch (_: Trouble) { Widgets.draw(applicationContext) } finally { jobFinished(job, false) } }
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

/** "An account changed." The lock screen never names anybody, whatever the phone allows there. */
internal object Alerts {
    private const val CHANNEL = "changes"
    fun allowed(context: Context) = context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED
    private fun manager(context: Context) = context.getSystemService(NotificationManager::class.java)

    fun tidy(context: Context, now: News) { manager(context).let { m -> m.activeNotifications.filter { n -> n.tag != null && now.changes.none { it.id == n.tag } }.forEach { m.cancel(it.tag, it.id) } } }
    fun show(context: Context, now: News) {
        val choices = context.office.choices; val manager = manager(context)
        tidy(context, now)
        val fresh = now.changes.filter { it.id !in choices.told }
        choices.told = now.changes.map { it.id }.toSet()
        if (!choices.alerts || !allowed(context)) return
        manager.createNotificationChannel(NotificationChannel(CHANNEL, context.getString(R.string.channel), NotificationManager.IMPORTANCE_HIGH).apply { lockscreenVisibility = Notification.VISIBILITY_PRIVATE })
        for (one in fresh.take(5)) manager.notify(one.id, 1, notice(context, one))
    }
    /** Many phones show everything on the lock screen. There, an alert names nobody unless the person allows names. */
    private fun mayName(context: Context) = context.office.choices.names || context.getSystemService(KeyguardManager::class.java).isDeviceSecure &&
        try { Settings.Secure.getInt(context.contentResolver, "lock_screen_allow_private_notifications", 1) == 0 } catch (_: RuntimeException) { false }
    internal fun notice(context: Context, one: Hint): Notification {
        fun base(title: String, text: String) = Notification.Builder(context, CHANNEL).setSmallIcon(R.drawable.status).setColor(0xFF0B7A5C.toInt())
            .setContentTitle(title).setContentText(text).setCategory(Notification.CATEGORY_STATUS).setWhen(one.at).setShowWhen(true).setAutoCancel(true)
        val open = Go.to(context, "change=${one.id}")
        if (!mayName(context)) return base("An account changed", "Open Identity Admin to see which.").setContentIntent(open).setVisibility(Notification.VISIBILITY_PUBLIC).build()
        return base(title(one.kind, one.first), strange(one.first, one.by, one.newDevice, one.newAddress, one.mine).let { if (it.isEmpty()) "Have a look at it." else "$it." }).setContentIntent(open)
            .setVisibility(Notification.VISIBILITY_PRIVATE).setPublicVersion(base("An account changed", "Unlock your phone to see which.").build())
            .addAction(Notification.Action.Builder(null, "Look at it", open).setAuthenticationRequired(true).build()).build()
    }
    fun clear(context: Context) = manager(context).cancelAll()
}

/** Ways into the app: to a page or to a change. The door is still closed there. */
internal object Go {
    const val PLACE = "place"
    fun intent(context: Context, place: String): Intent = Intent(context, AdminActivity::class.java).setAction("open").setData(Uri.parse("identity-admin-place:$place"))
        .putExtra(PLACE, place).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    fun to(context: Context, place: String): PendingIntent = PendingIntent.getActivity(context, 0, intent(context, place), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
}
