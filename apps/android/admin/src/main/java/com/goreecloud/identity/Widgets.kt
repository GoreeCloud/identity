// SPDX-License-Identifier: Apache-2.0
package com.goreecloud.identity

import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.ComponentName
import android.content.Context
import android.os.Bundle
import android.view.View
import android.widget.RemoteViews
import com.goreecloud.identity.admin.R
import kotlin.concurrent.thread

/*
 * Three widgets, as drawn. They show the last news that this phone got with the key that can do nothing else.
 * Other people can see a home screen: until the person allows names, a widget says that there is something, never who.
 */
private val WIDGETS = listOf(DoorWidget::class.java, PeopleWidget::class.java, HealthWidget::class.java)
private const val STALE = 6 * 60 * 60 * 1000L

/** What a widget says. shut: nobody is signed in on this phone. */
internal data class Face(val head: String, val words: String, val act: String? = null, val shut: Boolean = false, val place: String = "people", val lines: List<Boolean>? = null)
internal object Faces {
    private val OUT = Face("Not signed in", "Open the app once, then this shows how things are", shut = true)
    fun door(news: News?, on: Boolean, names: Boolean, now: Long): Face {
        if (!on || news == null) return OUT
        if (now - news.at > STALE) return Face("As of ${since(news.at, now).let { if (it == "today") clock(news.at) else it }}", "No connection to your private network since then")
        val n = news.count
        if (n == 0) return if (news.changes.isEmpty()) Face("All is well", "Nothing needs you") else Face("All is well", "${counted(news.changes.size)} ${if (news.changes.size == 1) "change is" else "changes are"} new", place = "changes")
        val place = if (news.open.isEmpty()) news.odd.singleOrNull()?.let { "change=${it.id}" } ?: "changes" else "people"
        if (!names) return Face("Something is new", "Open the app to see it", place = place)
        val first = news.open.firstOrNull()?.let { "${it.first} ${it.needs!!.second}" } ?: title(news.odd[0].kind, news.odd[0].first)
        return Face("${counted(n)} ${if (n == 1) "thing" else "things"} to look at", first, "Look at it", place = place)
    }
    /** The small one has room for two or three words. */
    fun small(news: News?, on: Boolean, now: Long): Face = door(news, on, false, now).let { if (it.head == "Something is new") it.copy(head = "Look at it") else it }
    fun people(news: News?): String = news?.people.orEmpty().let { all ->
        val setup = all.count { it.setup }; val need = all.count { it.needs != null }
        when { need > 0 -> "${counted(need)} ${if (need == 1) "needs" else "need"} you"; setup > 0 -> "${counted(setup)} ${if (setup == 1) "is" else "are"} not finished"; else -> "${counted(all.size)}, all complete" }
    }
    fun state(p: State): String = when { p.closed -> "Closed"; p.paused -> "Paused"; p.ended -> "Has ended"; p.setup -> "Not finished"; p.needs != null -> if (p.passkeys == 0) "No passkey" else some(p.codes, "code"); else -> "Complete" }
    private val AREAS = listOf("rules", "apps", "backup", "first", "closed")
    fun health(news: News?, on: Boolean, now: Long): Face {
        if (!on || news == null) return OUT.copy(words = "Open the app once")
        if (!news.health || now - news.checked > STALE) return Face("Not checked", if (news.health) "The last check was ${since(news.checked, now)}" else "The first result comes soon", place = "health")
        val lines = AREAS.map { it !in news.wrong }
        return Face(if (news.wrong.isEmpty()) "In order" else "${counted(news.wrong.size)} ${if (news.wrong.size == 1) "problem" else "problems"}",
            (if (news.backup > 0) "Backup ${since(news.backup, now)}, ${clock(news.backup)}" else "No backup yet") + "\nChecked ${clock(news.checked)}", place = "health", lines = lines)
    }
}

internal object Widgets {
    fun draw(context: Context) {
        val manager = AppWidgetManager.getInstance(context) ?: return
        for (kind in WIDGETS) for (id in manager.getAppWidgetIds(ComponentName(context, kind))) draw(context, manager, kind, id)
    }
    fun draw(context: Context, manager: AppWidgetManager, kind: Class<*>, id: Int) {
        val options = manager.getAppWidgetOptions(id)
        fun size(name: String, usual: Int) = options.getInt(name).takeIf { it > 0 } ?: usual
        // Android gives two sizes: one for each way of holding the phone.
        manager.updateAppWidget(id, RemoteViews(picture(context, kind, size(AppWidgetManager.OPTION_APPWIDGET_MAX_WIDTH, 265)), picture(context, kind, size(AppWidgetManager.OPTION_APPWIDGET_MIN_WIDTH, 265))))
    }
    internal fun picture(context: Context, kind: Class<*>, width: Int): RemoteViews {
        val app = context.office; val news = app.keeper.news; val on = app.keeper.watching; val now = System.currentTimeMillis(); val names = app.choices.names
        return when (kind) {
            DoorWidget::class.java -> if (width >= 200) door(context, Faces.door(news, on, names, now), R.layout.widget_door_wide, true) else door(context, Faces.small(news, on, now), R.layout.widget_door_small, false)
            PeopleWidget::class.java -> people(context, news.takeIf { on }, names, if (width >= 330) 4 else if (width >= 200) 3 else 2)
            else -> health(context, Faces.health(news, on, now))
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
    private fun door(context: Context, face: Face, layout: Int, wide: Boolean) = RemoteViews(context.packageName, layout).apply {
        setImageViewResource(R.id.door, if (face.shut) R.drawable.door_shut else R.drawable.door_open)
        setTextViewText(R.id.head, face.head)
        if (wide) { setTextViewText(R.id.words, face.words); say(R.id.act, face.act) }
        setContentDescription(R.id.root, "${face.head}. ${face.words}"); setOnClickPendingIntent(R.id.root, Go.to(context, face.place))
    }
    private fun people(context: Context, news: News?, names: Boolean, most: Int) = RemoteViews(context.packageName, R.layout.widget_people).apply {
        removeAllViews(R.id.people)
        val all = news?.people.orEmpty()
        // Whoever needs something comes first. The rest stands behind a number.
        val shown = all.sortedByDescending { if (it.needs != null) 2 else if (it.setup) 1 else 0 }.take(most)
        for (p in shown) addView(R.id.people, RemoteViews(context.packageName, if (names) R.layout.widget_person else R.layout.widget_print).apply { lines(p.lines); if (names) { setTextViewText(R.id.name, p.first); setTextViewText(R.id.words, Faces.state(p)) } })
        if (shown.isEmpty()) addView(R.id.people, RemoteViews(context.packageName, R.layout.widget_print).apply { lines(null) })
        val head = if (news == null) "Not signed in" else Faces.people(news)
        say(R.id.head, if (names && news != null) null else head)
        setContentDescription(R.id.root, "People. $head"); setOnClickPendingIntent(R.id.root, Go.to(context, "people"))
    }
    private fun health(context: Context, face: Face) = RemoteViews(context.packageName, R.layout.widget_health).apply {
        lines(face.lines); setTextViewText(R.id.head, face.head); setTextViewText(R.id.words, face.words)
        setContentDescription(R.id.root, "Health. ${face.head}. ${face.words}"); setOnClickPendingIntent(R.id.root, Go.to(context, face.place))
    }
}

/** Android asks for a picture when a widget is placed or resized, and every half hour. */
abstract class AdminWidget : AppWidgetProvider() {
    private fun later(context: Context, work: () -> Unit) { val pending = goAsync(); thread { try { work() } finally { pending?.finish() } } }
    override fun onUpdate(context: Context, manager: AppWidgetManager, ids: IntArray) = later(context) { ids.forEach { Widgets.draw(context, manager, javaClass, it) } }
    override fun onAppWidgetOptionsChanged(context: Context, manager: AppWidgetManager, id: Int, options: Bundle) = later(context) { Widgets.draw(context, manager, javaClass, id) }
}
class DoorWidget : AdminWidget()
class PeopleWidget : AdminWidget()
class HealthWidget : AdminWidget()
