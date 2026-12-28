// SPDX-License-Identifier: Apache-2.0
package com.goreecloud.identity

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.os.Handler
import android.os.Looper

/** adb shell am start -n com.goreecloud.identity/.FixtureActivity --es scene complete|codes|new|setup|offline|quiet --es place you */
class FixtureActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val app = identity
        val scene = intent.getStringExtra("scene") ?: "complete"
        val server = FixtureServer(scene)
        val vault = FixtureVault { state -> Handler(Looper.getMainLooper()).postDelayed({ app.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse("$REDIRECT?code=fixture&state=$state&kc_action_status=success")).setPackage(packageName).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }, 2500) }
        server.nonce = { vault.pending?.nonce ?: vault.last }
        app.choices.apply { server_(if (scene == "setup") "" else "identity.example.org"); ready = scene != "setup"; tip = intent.getIntExtra("tip", TIPS); lock = intent.getBooleanExtra("lock", false); details = intent.getBooleanExtra("details", false); told = emptySet(); if (intent.hasExtra("alerts")) alerts = intent.getBooleanExtra("alerts", false) }
        if (intent.getBooleanExtra("ideas", false)) app.choices.apply {
            ideas = listOf(Idea("week", "Your week in one picture", "When and where you signed in", "It may miss sign-ins from before today. Sends nothing."), Idea("names", "Names for your devices", "“Kitchen tablet” instead of “Chrome on Android”", "The person who runs this sees the names, too."))
            labs = Labs(ideas)
        }
        if (scene != "setup") vault.session = Session("https://identity.example.org", "robin", "", "r", 0, 0)
        app.keeper = Keeper(app, server, vault, app.choices)
        if (intent.getBooleanExtra("widgets", false) || scene != "setup") Thread { try { app.keeper.look() } catch (_: Trouble) { }; if (scene == "offline") server.down = true }.apply { start(); join(3000) }
        app.screenshots.choose(com.goreecloud.ui.material3.GoreeScreenshotMode.Always)
        if (intent.getBooleanExtra("widgets", false)) startActivity(Intent(this, WidgetsActivity::class.java).putExtra("pin", intent.getStringExtra("pin")).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK))
        else startActivity(Go.intent(this, intent.getStringExtra("place") ?: "you").addFlags(Intent.FLAG_ACTIVITY_CLEAR_TASK))
        finish()
    }
    private fun Choices.server_(text: String) { server = text }
}
private class FixtureVault(private val leaves: (String) -> Unit) : Vault {
    var last = ""
    override var session: Session? = null
    override var pending: Pending? = null
        set(value) { field = value; if (value != null) { last = value.nonce; leaves(value.state) } }
    override var seen: String? = null
    override var photo: String? = null
}
