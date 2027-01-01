// SPDX-License-Identifier: Apache-2.0
package com.goreecloud.identity

import android.app.Activity
import android.content.Intent
import android.graphics.Color
import android.os.Bundle
import android.view.Gravity
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ScrollView
import com.goreecloud.ui.material3.GoreeScreenshotMode

/** adb shell am start -n com.goreecloud.identity.admin/com.goreecloud.identity.FixtureActivity --es scene well|busy|paused|new|setup|away|stranger --es place people|changes|health */
class FixtureActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val app = office; val scene = intent.getStringExtra("scene") ?: "well"
        val server = FixtureOffice(scene).apply { stranger = scene == "stranger" }
        app.choices.apply { this.server = "identity-admin.example.org"; ready = scene != "setup"; tip = intent.getIntExtra("tip", TIPS); names = intent.getBooleanExtra("names", false); told = emptySet(); if (intent.hasExtra("alerts")) alerts = intent.getBooleanExtra("alerts", false) }
        app.keys = { FixtureOffice.ANSWER }
        val vault = object : Vault { override var hello: String? = if (scene == "setup") null else "Alex"; override var key: String? = null; override var news: String? = null }
        app.keeper = Keeper(app, server, vault, app.choices)
        if (intent.getBooleanExtra("inside", scene != "setup" && scene != "stranger" && scene != "locked")) Thread { try { app.keeper.finish(app.keeper.begin(), FixtureOffice.ANSWER); if (intent.getBooleanExtra("news", false)) { app.choices.told = emptySet(); app.keeper.hear() } } catch (_: Trouble) { } }.apply { start(); join(4000) }
        if (scene == "away") server.down = true
        if (intent.getBooleanExtra("old", false)) server.fresh = false
        app.screenshots.choose(GoreeScreenshotMode.Always); app.screenshots.chooseForSecrets(GoreeScreenshotMode.Always) // Only here, to look at the pages.
        if (intent.getBooleanExtra("widgets", false)) startActivity(Intent(this, WidgetsActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK))
        else startActivity(Go.intent(this, intent.getStringExtra("place") ?: "people").addFlags(Intent.FLAG_ACTIVITY_CLEAR_TASK))
        finish()
    }
}
/** All widgets in their usual sizes, the way a home screen draws them. */
class WidgetsActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val d = resources.displayMetrics.density
        val page = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; gravity = Gravity.CENTER_HORIZONTAL; setBackgroundColor(Color.rgb(20, 80, 90)); setPadding(0, (48 * d).toInt(), 0, (64 * d).toInt()) }
        for ((kind, w, h) in listOf(Triple(DoorWidget::class.java, 128, 151), Triple(DoorWidget::class.java, 265, 151), Triple(PeopleWidget::class.java, 265, 151), Triple(HealthWidget::class.java, 265, 151))) {
            val box = FrameLayout(this)
            box.addView(Widgets.picture(this, kind, w).apply(this, box))
            page.addView(box, LinearLayout.LayoutParams((w * d).toInt(), (h * d).toInt()).apply { topMargin = (14 * d).toInt() })
        }
        setContentView(ScrollView(this).apply { isFillViewport = true; addView(page) })
    }
}
