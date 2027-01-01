// SPDX-License-Identifier: Apache-2.0
package com.goreecloud.identity

import android.content.Context
import org.json.JSONObject

/**
 * What stays on the phone, encrypted with a key that never leaves the Android Keystore: the renewal token, a
 * sign-in that is under way, and what was seen last. No password, no passkey, no recovery code. Not in backups.
 * Adapted from the Android app of GoreeCloud Drive (Apache-2.0).
 */
internal interface Vault {
    var session: Session?
    var pending: Pending?
    var seen: String?
    var photo: String?
}
internal class KeystoreVault(context: Context) : Vault {
    private val sealed = Sealed(context, "account", "identity-account")
    private fun read(name: String) = sealed.read(name)
    private fun write(name: String, text: String?) = sealed.write(name, text)

    override var session: Session?
        get() = read("session")?.let { text -> try { JSONObject(text).run { Session(getString("origin"), getString("subject"), "", getString("refresh"), 0, 0) } } catch (_: Exception) { null } }
        set(value) = write("session", value?.let { JSONObject(mapOf("origin" to it.origin, "subject" to it.subject, "refresh" to it.refresh)).toString() })
    override var pending: Pending?
        get() = read("pending")?.let(Pending::load)
        set(value) = write("pending", value?.save())
    override var seen: String?
        get() = read("seen")
        set(value) = write("seen", value)
    override var photo: String?
        get() = read("photo")
        set(value) = write("photo", value)
}

/** Choices of the person. Nothing here is secret. */
internal class Choices(context: Context) {
    private val store = context.getSharedPreferences("choices", Context.MODE_PRIVATE)
    private fun flag(name: String, usual: Boolean) = store.getBoolean(name, usual)
    private fun keep(name: String, value: Boolean) = store.edit().putBoolean(name, value).apply()
    var server: String get() = store.getString("server", null) ?: BuildConfig.DEFAULT_SERVER
        set(value) = store.edit().putString("server", value).apply()
    var alerts: Boolean get() = flag("alerts", false); set(value) = keep("alerts", value)
    var lock: Boolean get() = flag("lock", true); set(value) = keep("lock", value)
    /** Off: a widget says only that there is something, never what. */
    var details: Boolean get() = flag("details", false); set(value) = keep("details", value)
    var glass: Boolean get() = flag("glass", true); set(value) = keep("glass", value)
    /** GoreeCloud Labs: what the person turned on, and which ideas are no longer new. */
    var labs: Labs get() = Labs(ideas, flag("labs-tell", true), some("labs-known"), some("labs-on"))
        set(value) = store.edit().putBoolean("labs-tell", value.tell).putStringSet("labs-known", value.known).putStringSet("labs-on", value.on).apply()
    /** What can be tried. Only the made-up example shows something else than IDEAS. */
    var ideas = IDEAS
    private fun some(name: String) = store.getStringSet(name, emptySet()).orEmpty().toSet()
    /** False until the first setup has ended. */
    var ready: Boolean get() = flag("ready", false); set(value) = keep("ready", value)
    /** The tip that comes next. Above the last one there are no more. */
    var tip: Int get() = store.getInt("tip", 0)
        set(value) = store.edit().putInt("tip", value).apply()
    /** Changes for which this phone already gave an alert. */
    var told: Set<String> get() = some("told")
        set(value) = store.edit().putStringSet("told", value).apply()
}
