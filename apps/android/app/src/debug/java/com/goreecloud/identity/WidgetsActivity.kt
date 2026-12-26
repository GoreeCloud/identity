// SPDX-License-Identifier: Apache-2.0
package com.goreecloud.identity

import android.app.Activity
import android.graphics.Color
import android.os.Bundle
import android.view.Gravity
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ScrollView

/** All widgets in their usual sizes, the way a home screen draws them. */
class WidgetsActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        intent.getStringExtra("pin")?.let { kind -> getSystemService(android.appwidget.AppWidgetManager::class.java).requestPinAppWidget(android.content.ComponentName(this, "com.goreecloud.identity.$kind"), null, null) }
        val d = resources.displayMetrics.density
        val page = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; gravity = Gravity.CENTER_HORIZONTAL; setBackgroundColor(Color.rgb(94, 122, 143)); setPadding(0, (48 * d).toInt(), 0, (64 * d).toInt()) }
        for ((kind, w, h) in listOf(Triple(PrintWidget::class.java, 150, 165), Triple(PrintWidget::class.java, 340, 165), Triple(ChangesWidget::class.java, 340, 165), Triple(AppsWidget::class.java, 340, 130), Triple(AppsWidget::class.java, 340, 78))) {
            val box = FrameLayout(this)
            box.addView(Widgets.picture(this, kind, w, h).apply(this, box))
            page.addView(box, LinearLayout.LayoutParams((w * d).toInt(), (h * d).toInt()).apply { topMargin = (14 * d).toInt() })
        }
        setContentView(ScrollView(this).apply { isFillViewport = true; addView(page) })
    }
}
