// SPDX-License-Identifier: Apache-2.0
package com.goreecloud.identity

import android.Manifest
import android.app.KeyguardManager
import android.appwidget.AppWidgetManager
import android.content.ActivityNotFoundException
import android.content.ComponentName
import android.content.Intent
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.CancellationSignal
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import com.goreecloud.ui.material3.GoreeAccent
import com.goreecloud.ui.material3.GoreeCloudExpressiveTheme

class IdentityActivity : ComponentActivity() {
    private val model: IdentityModel by viewModels()
    private var asked: ((Boolean) -> Unit)? = null
    private val permission = registerForActivityResult(ActivityResultContracts.RequestPermission()) { asked?.invoke(it); asked = null }
    private val picture = registerForActivityResult(ActivityResultContracts.PickVisualMedia()) { model.chose(it) }
    private val lockScreen = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { if (it.resultCode == RESULT_OK) model.unlocked() }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        // Only a new answer is used. After turning the phone the intent is still the old one.
        if (savedInstanceState == null) answer(intent)
        setContent {
            // The system's choice "remove animations" counts here too.
            val still = remember { Settings.Global.getFloat(contentResolver, Settings.Global.ANIMATOR_DURATION_SCALE, 1f) == 0f }
            GoreeCloudExpressiveTheme(accent = GoreeAccent.Neutral, reduceMotion = still) {
                LaunchedEffect(model.outside) { model.outside?.let { model.outside = null; if (!browse(it)) model.noBrowser() } }
                LaunchedEffect(model.phase) { if (model.phase == Phase.Locked) unlock() }
                CompositionLocalProvider(LocalStill provides still) { Identity(model, remember { doors() }) }
            }
        }
    }
    override fun onNewIntent(intent: Intent) { super.onNewIntent(intent); answer(intent) }
    override fun onStart() { super.onStart(); model.here() }
    override fun onStop() { super.onStop(); if (!isChangingConfigurations) model.away() }

    private fun answer(intent: Intent?) {
        val data = intent?.dataString ?: return
        if (intent.action == Intent.ACTION_VIEW && data.startsWith(REDIRECT)) { intent.data = null; model.arrive(data) }
        // Other apps could send this too. It only opens a page; every step still needs a press here.
        else if (intent.action == "open") intent.getStringExtra(Go.PLACE)?.let(model::go)
    }
    // The person's own browser: this app never sees a password, and a sign-in that is open there can be used.
    private fun browse(address: String): Boolean = try { startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(address)).addCategory(Intent.CATEGORY_BROWSABLE)); true } catch (_: ActivityNotFoundException) { false }

    private fun doors() = Doors(::unlock,
        { then -> if (Alerts.allowed(this)) then(true) else { asked = then; permission.launch(Manifest.permission.POST_NOTIFICATIONS) } },
        { subject, text -> try { startActivity(Intent(Intent.ACTION_SENDTO, Uri.parse("mailto:")).putExtra(Intent.EXTRA_EMAIL, arrayOf(model.seen?.me?.contact.orEmpty())).putExtra(Intent.EXTRA_SUBJECT, subject).putExtra(Intent.EXTRA_TEXT, text)) } catch (_: ActivityNotFoundException) { model.problem = "This phone has no mail app." } },
        { browse(it) },
        { app -> try { startActivity(opens(this, app)) } catch (_: ActivityNotFoundException) { model.problem = "Nothing on this phone opens ${app.title}." } },
        { getSystemService(AppWidgetManager::class.java).run { isRequestPinAppWidgetSupported && requestPinAppWidget(ComponentName(this@IdentityActivity, PrintWidget::class.java), null, null) } },
        identity.screenshots) { model.choosing(); picture.launch(PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly)) }

    /** Android itself asks for the fingerprint, face or PIN. This app only hears yes or no. */
    private fun unlock() {
        if (!model.canLock) return model.unlocked()
        if (Build.VERSION.SDK_INT >= 30) {
            BiometricPrompt.Builder(this).setTitle("Unlock Identity").setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG or BiometricManager.Authenticators.DEVICE_CREDENTIAL).build()
                .authenticate(CancellationSignal(), mainExecutor, object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) = model.unlocked()
                })
        } else @Suppress("DEPRECATION") getSystemService(KeyguardManager::class.java).createConfirmDeviceCredentialIntent("Unlock Identity", null)?.let(lockScreen::launch)
    }
}
