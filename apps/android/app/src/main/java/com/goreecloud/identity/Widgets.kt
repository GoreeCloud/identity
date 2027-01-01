// SPDX-License-Identifier: Apache-2.0
package com.goreecloud.identity

import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.view.View
import android.widget.RemoteViews
import kotlin.concurrent.thread

/*
 * Three widgets, as drawn. The home screen shows them, so these are instructions for it (RemoteViews). Other
 * people can see a home screen: until the person allows details, a widget says that there is something, never what.
 */
private val WIDGETS = listOf(PrintWidget::class.java, ChangesWidget::class.java, AppsWidget::class.java)
private const val STALE = 6 * 60 * 60 * 1000L

/** What a widget says. lines is null while the print is dark. */
internal data class Face(val head: String, val words: String, val lines: List<Boolean>?, val act: String? = null, val place: String = "")

internal object Faces {
    fun print(seen: Seen?, signedIn: Boolean, details: Boolean, now: Long): Face {
        if (!signedIn) return Face("Not signed in", "It lights up when you sign in", null, "Sign in")
        val me = seen?.me ?: return Face("Loading", "One moment", null)
        if (now - seen.at > STALE) return Face("As of ${since(seen.at, now).let { if (it == "today") clock(seen.at) else it }}", "No connection since then", null)
        if (me.complete) return Face("In order", "Password, passkeys and recovery codes", me.lines)
        if (!details) return Face("Needs you", "Open to see what is missing", me.lines)
        if (me.passkeys.isEmpty()) return Face("No passkey", "Each sign-in uses up a recovery code", me.lines, "Add one")
        if (me.codes > 3) return Face("No password", "You need one with a recovery code", me.lines)
        return Face(if (me.codes == 1) "1 code left" else if (me.codes == 0) "No codes left" else "${me.codes} codes left", "They let you in if you lose your devices", me.lines, "Make new ones")
    }
    /** place is the change that is asked about. */
    fun changes(seen: Seen?, signedIn: Boolean, details: Boolean, now: Long): Face {
        if (!signedIn) return Face("Not signed in", "Changes appear here", null, "Sign in")
        if (seen == null) return Face("Loading", "One moment", null)
        if (seen.changes == null) return Face("No record", "Your GoreeCloud does not keep one", null)
        val one = seen.open.firstOrNull() ?: return Face("Nothing new", seen.changes.firstOrNull()?.let { "Last change ${dayName(it.at, now).let { d -> if (d == "Today" || d == "Yesterday") d.replaceFirstChar { c -> c.lowercaseChar() } else "on $d" }}" } ?: "No change yet", ALL)
        if (!details) return Face("Something changed", "Open to see what it was", null, "Look", "changes")
        return Face(short(one), "${dayName(one.at, now)}, ${clock(one.at)}" + if (one.about.isNotEmpty()) ": ${one.about}" else "", null, null, one.id)
    }
    val ALL = List(5) { true }
}

internal object Widgets {
    fun draw(context: Context, note: String? = null) {
        val manager = AppWidgetManager.getInstance(context) ?: return
        for (kind in WIDGETS) for (id in manager.getAppWidgetIds(ComponentName(context, kind))) draw(context, manager, kind, id, note)
    }
    fun draw(context: Context, manager: AppWidgetManager, kind: Class<*>, id: Int, note: String? = null) {
        val options = manager.getAppWidgetOptions(id)
        fun size(name: String, usual: Int) = options.getInt(name).takeIf { it > 0 } ?: usual
        fun face(w: Int, h: Int) = picture(context, kind, w, h, note)
        // Android gives two sizes: one for each way of holding the phone.
        val upright = face(size(AppWidgetManager.OPTION_APPWIDGET_MIN_WIDTH, 265), size(AppWidgetManager.OPTION_APPWIDGET_MAX_HEIGHT, 151))
        val sideways = face(size(AppWidgetManager.OPTION_APPWIDGET_MAX_WIDTH, 265), size(AppWidgetManager.OPTION_APPWIDGET_MIN_HEIGHT, 151))
        manager.updateAppWidget(id, RemoteViews(sideways, upright))
    }
    internal fun picture(context: Context, kind: Class<*>, width: Int, height: Int, note: String? = null): RemoteViews {
        val app = context.identity
        val seen = app.keeper.seen; val inside = app.keeper.signedIn; val details = app.choices.details; val now = System.currentTimeMillis()
        val large = context.resources.configuration.fontScale > 1.3f
        return when (kind) {
            PrintWidget::class.java -> print(context, Faces.print(seen, inside, details, now), width >= 200, large)
            ChangesWidget::class.java -> changes(context, Faces.changes(seen, inside, details, now), details, large && height >= 220, note)
            else -> apps(context, seen, inside, height >= 110)
        }
    }

    private val STEMS = intArrayOf(R.id.stem0, R.id.stem1, R.id.stem2, R.id.stem3, R.id.stem4)
    private val LIT = intArrayOf(R.drawable.print_0_lit, R.drawable.print_1_lit, R.drawable.print_2_lit, R.drawable.print_3_lit, R.drawable.print_4_lit)
    private val REST = intArrayOf(R.drawable.print_0_rest, R.drawable.print_1_rest, R.drawable.print_2_rest, R.drawable.print_3_rest, R.drawable.print_4_rest)
    private fun RemoteViews.lines(lines: List<Boolean>?) {
        setImageViewResource(R.id.arch, if (lines == null) R.drawable.print_arch_rest else R.drawable.print_arch_lit)
        STEMS.forEachIndexed { i, id -> setImageViewResource(id, if (lines?.getOrNull(i) == true) LIT[i] else REST[i]) }
    }
    private fun RemoteViews.say(id: Int, text: String?) { setViewVisibility(id, if (text == null) View.GONE else View.VISIBLE); if (text != null) setTextViewText(id, text) }

    private fun print(context: Context, face: Face, wide: Boolean, large: Boolean) = RemoteViews(context.packageName, if (wide) R.layout.widget_print_wide else R.layout.widget_print_small).apply {
        lines(face.lines)
        setTextViewText(R.id.head, face.head)
        if (wide) { say(R.id.words, if (large && face.act != null) null else face.words); say(R.id.act, face.act) }
        setContentDescription(R.id.root, "${face.head}. ${face.words}")
        setOnClickPendingIntent(R.id.root, Go.to(context, "you"))
    }
    private fun changes(context: Context, face: Face, details: Boolean, tall: Boolean, note: String?) = RemoteViews(context.packageName, if (tall) R.layout.widget_change_tall else R.layout.widget_change).apply {
        val asks = details && face.place.isNotEmpty()
        setImageViewResource(R.id.line, if (face.lines != null) R.drawable.line_lit else R.drawable.line_rest)
        setTextViewText(R.id.head, face.head)
        setTextViewText(R.id.words, note ?: face.words)
        setViewVisibility(R.id.answers, if (asks) View.VISIBLE else View.GONE)
        say(R.id.act, face.act)
        setOnClickPendingIntent(R.id.root, Go.to(context, if (asks) "question=${face.place}" else "changes"))
        if (asks) {
            setOnClickPendingIntent(R.id.mine, Said.mine(context, face.place))
            setOnClickPendingIntent(R.id.not_mine, Go.to(context, "not-me=${face.place}"))
        }
        if (face.act != null) setOnClickPendingIntent(R.id.act, Go.to(context, "changes"))
    }
    private val SLOTS = listOf(Triple(R.id.app0, R.id.icon0, R.id.name0), Triple(R.id.app1, R.id.icon1, R.id.name1), Triple(R.id.app2, R.id.icon2, R.id.name2), Triple(R.id.app3, R.id.icon3, R.id.name3))
    private fun apps(context: Context, seen: Seen?, inside: Boolean, tall: Boolean) = RemoteViews(context.packageName, if (tall) R.layout.widget_apps else R.layout.widget_apps_slim).apply {
        val apps = seen?.me?.apps.orEmpty()
        val empty = !inside || apps.isEmpty()
        setViewVisibility(R.id.none, if (empty) View.VISIBLE else View.GONE)
        setViewVisibility(R.id.some, if (empty) View.GONE else View.VISIBLE)
        if (empty) { lines(null); setTextViewText(R.id.head, if (!inside) "Sign in" else if (seen == null) "Loading" else "No apps yet"); setTextViewText(R.id.words, "Your apps appear here"); setOnClickPendingIntent(R.id.root, Go.to(context, "you")) }
        SLOTS.forEachIndexed { i, (slot, icon, name) ->
            val app = apps.getOrNull(i)
            setViewVisibility(slot, if (app == null) View.GONE else View.VISIBLE)
            if (app != null) {
                setImageViewResource(icon, iconOf(app.icon))
                setContentDescription(slot, "Open ${app.title}")
                if (tall) setTextViewText(name, app.title.removePrefix("GoreeCloud "))
                setOnClickPendingIntent(slot, PendingIntent.getActivity(context, i, opens(context, app), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT))
            }
        }
    }
}

internal fun iconOf(name: String) = when (name) { "drive" -> R.drawable.app_drive; "notify" -> R.drawable.app_notify; "search" -> R.drawable.app_search; "goreeshield" -> R.drawable.app_goreeshield; else -> R.drawable.app_other }
/** The app on this phone if it is here, otherwise its page. */
internal fun opens(context: Context, app: Own): Intent = context.packageManager.getLaunchIntentForPackage("com.goreecloud.${app.icon}")
    ?: app.url?.let { Intent(Intent.ACTION_VIEW, Uri.parse(it)).addCategory(Intent.CATEGORY_BROWSABLE) } ?: Go.intent(context, "you")

/** Android asks for a picture when a widget is placed or resized, and every half hour. */
abstract class IdentityWidget : AppWidgetProvider() {
    private fun later(context: Context, work: () -> Unit) { val pending = goAsync(); thread { try { work() } finally { pending?.finish() } } }
    override fun onUpdate(context: Context, manager: AppWidgetManager, ids: IntArray) = later(context) { ids.forEach { Widgets.draw(context, manager, javaClass, it) } }
    override fun onAppWidgetOptionsChanged(context: Context, manager: AppWidgetManager, id: Int, options: Bundle) = later(context) { Widgets.draw(context, manager, javaClass, id) }
}
class PrintWidget : IdentityWidget()
class ChangesWidget : IdentityWidget()
class AppsWidget : IdentityWidget()
