// SPDX-License-Identifier: Apache-2.0
package com.goreecloud.identity

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Small files, encrypted with a key that never leaves the Android Keystore. Not in backups. Adapted from the Android app of GoreeCloud Drive (Apache-2.0). */
internal class Sealed(context: Context, name: String, private val alias: String) {
    private val folder = File(context.noBackupFilesDir, name).apply { mkdirs() }
    private fun key(): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (store.getKey(alias, null) as? SecretKey)?.let { return it }
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").apply {
            init(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).setKeySize(256).build())
        }.generateKey()
    }
    @Synchronized fun write(name: String, text: String?) {
        val file = AtomicFile(File(folder, name))
        if (text == null) { file.delete(); return }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key()); updateAAD(name.toByteArray()) }
        val sealed = cipher.iv + cipher.doFinal(text.toByteArray())
        val out = file.startWrite()
        try { out.write(sealed); file.finishWrite(out) } catch (e: Exception) { file.failWrite(out); throw e }
    }
    // What cannot be read any more, for example after the lock screen was reset, counts as signed out.
    @Synchronized fun read(name: String): String? = try {
        val sealed = AtomicFile(File(folder, name)).readFully()
        Cipher.getInstance("AES/GCM/NoPadding").run {
            init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, sealed, 0, IV)); updateAAD(name.toByteArray())
            String(doFinal(sealed, IV, sealed.size - IV))
        }
    } catch (_: Exception) { null }
    private companion object { const val IV = 12 }
}
