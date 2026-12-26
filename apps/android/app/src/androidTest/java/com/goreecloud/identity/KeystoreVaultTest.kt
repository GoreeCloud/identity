// SPDX-License-Identifier: Apache-2.0
package com.goreecloud.identity

import android.content.ContextWrapper
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

/** On a phone, because only there is a key store. It uses a folder of its own, never the app's sign-in. */
@RunWith(AndroidJUnit4::class)
class KeystoreVaultTest {
    private val context = object : ContextWrapper(InstrumentationRegistry.getInstrumentation().targetContext) {
        override fun getNoBackupFilesDir() = File(cacheDir, "vault-test").apply { mkdirs() }
    }
    private val folder = File(context.noBackupFilesDir, "account")
    private val session = Session("https://identity.example.org", "person", "access-secret", "renewal-secret", 5, 6)
    private val pending = Pending("https://identity.example.org", "verifier-secret", "state", "nonce", 7, Step.Prove, "not-me:1")

    @Test fun keepsASignInAndNothingReadable() {
        KeystoreVault(context).apply { this.session = this@KeystoreVaultTest.session; pending = this@KeystoreVaultTest.pending; seen = "what was seen" }
        val again = KeystoreVault(context)
        assertEquals(session.copy(access = "", renewAt = 0, expiresAt = 0), again.session)
        assertEquals(pending, again.pending); assertEquals("what was seen", again.seen)
        val files = folder.listFiles()!!
        assertEquals(setOf("session", "pending", "seen"), files.map { it.name }.toSet())
        for (file in files) assertFalse(file.readBytes().toString(Charsets.ISO_8859_1).let { "secret" in it || "seen" in it || "example" in it })
        // A changed file, or one in the place of another, counts as signed out.
        val whole = File(folder, "session").readBytes()
        File(folder, "session").writeBytes(whole.copyOf().also { it[20] = (it[20] + 1).toByte() }); assertNull(again.session)
        File(folder, "session").writeBytes(File(folder, "pending").readBytes()); assertNull(again.session)
        File(folder, "session").writeBytes(whole); assertNotNull(again.session)
        again.session = null; again.pending = null; again.seen = null
        assertTrue(folder.listFiles()!!.isEmpty()); assertNull(KeystoreVault(context).session)
    }
}
