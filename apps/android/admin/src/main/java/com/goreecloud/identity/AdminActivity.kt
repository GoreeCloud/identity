// SPDX-License-Identifier: Apache-2.0
package com.goreecloud.identity

import android.Manifest
import android.content.ActivityNotFoundException
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.os.PersistableBundle
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.credentials.CredentialManager
import androidx.credentials.GetCredentialRequest
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.exceptions.NoCredentialException
import com.goreecloud.ui.material3.GoreeAccent
import com.goreecloud.ui.material3.GoreeCloudExpressiveTheme
import kotlinx.coroutines.delay

class AdminActivity : ComponentActivity() {
    private val model: AdminModel by viewModels()
    private var asked: ((Boolean) -> Unit)? = null
    private val permission = registerForActivityResult(ActivityResultContracts.RequestPermission()) { asked?.invoke(it); asked = null }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        if (savedInstanceState == null) place(intent)
        setContent {
            // The system's choice "remove animations" counts here too.
            val still = remember { Settings.Global.getFloat(contentResolver, Settings.Global.ANIMATOR_DURATION_SCALE, 1f) == 0f }
            GoreeCloudExpressiveTheme(accent = GoreeAccent.Neutral, reduceMotion = still) {
                LaunchedEffect(Unit) { while (true) { delay(20_000); model.tick() } }
                CompositionLocalProvider(LocalStill provides still) { Admin(model, remember { doors() }) }
            }
        }
    }
    override fun onNewIntent(intent: Intent) { super.onNewIntent(intent); place(intent) }
    override fun onStart() { super.onStart(); model.keys = office.keys ?: ::passkey; model.here() }
    override fun onDestroy() { super.onDestroy(); model.keys = null }
    override fun onUserInteraction() { super.onUserInteraction(); model.touched() }

    // Other apps could send this too. It only names a page; the door stays closed, and every step still needs a press here.
    private fun place(intent: Intent?) { if (intent?.action == "open") intent.getStringExtra(Go.PLACE)?.let(model::go) }

    /** Android shows its own window for the fingerprint, face or PIN. This app gets only the signed answer. */
    private suspend fun passkey(request: String): String = try {
        val got = CredentialManager.create(this).getCredential(this, GetCredentialRequest(listOf(GetPublicKeyCredentialOption(request)))).credential
        (got as? PublicKeyCredential)?.authenticationResponseJson ?: fail("refused", Entry.UNREAD)
    } catch (e: GetCredentialCancellationException) { fail("cancelled", "", e) }
    catch (e: NoCredentialException) { fail("refused", "This phone has no passkey for your Identity. Is it on another phone?", e) }
    catch (e: GetCredentialException) { fail("refused", "Android could not use the passkey. ${clean(e.errorMessage?.toString(), 160)}".trim(), e) }

    private fun start(intent: Intent, sorry: String) = try { startActivity(intent) } catch (_: ActivityNotFoundException) { model.problem = sorry }
    private fun app(name: String, sorry: String) { packageManager.getLaunchIntentForPackage(name)?.let { start(it, sorry) } ?: run { model.problem = sorry } }
    private fun doors() = Doors(
        { then -> if (Alerts.allowed(this)) then(true) else { asked = then; permission.launch(Manifest.permission.POST_NOTIFICATIONS) } },
        { subject, text -> start(Intent(Intent.ACTION_SENDTO, Uri.parse("mailto:")).putExtra(Intent.EXTRA_EMAIL, arrayOf(model.seen?.contact.orEmpty())).putExtra(Intent.EXTRA_SUBJECT, subject).putExtra(Intent.EXTRA_TEXT, text), "This phone has no mail app.") },
        { start(Intent(Intent.ACTION_VIEW, Uri.parse(it)).addCategory(Intent.CATEGORY_BROWSABLE), "This phone has no browser.") },
        { app("com.goreecloud.identity", "The Identity app is not on this phone.") }, { app("io.netbird.client", "NetBird is not on this phone.") },
        { text ->
            // Android then hides the text in its own preview, and other devices do not get it.
            getSystemService(ClipboardManager::class.java).setPrimaryClip(ClipData.newPlainText("Account", text).apply { description.extras = PersistableBundle().apply { putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true) } })
        }, office.screenshots)
}
