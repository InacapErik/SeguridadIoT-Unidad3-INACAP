package com.inacap.seguridadiot

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import java.io.File
import java.io.FileNotFoundException
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

internal class RegistroTelemetria(private val context: Context) {
    private val local = AtomicFile(File(context.filesDir, "estado-iot.txt"))
    private var replicated: String? = null

    @Synchronized
    fun record(state: EnlaceHttp.Status) {
        val snapshot = "${state.boot};${state.events};${state.motion};${state.light}\n"
        val previous = try {
            local.openRead().bufferedReader().use { it.readText() }
        } catch (_: FileNotFoundException) {
            null
        }
        if (previous != snapshot) write(local, snapshot.toByteArray())

        val directory = context.getExternalFilesDir(null) ?: return
        val file = File(directory, "estado-iot.gcm")
        if (replicated == snapshot && file.exists()) return
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.ENCRYPT_MODE, replicaKey())
        }
        val encrypted = cipher.iv + cipher.doFinal(snapshot.toByteArray())
        write(AtomicFile(file), encrypted)
        replicated = snapshot
    }

    private fun replicaKey(): SecretKey {
        val alias = "unidad3-telemetria"
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val existing = store.getKey(alias, null) as? SecretKey
        if (existing != null) return existing
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run {
            init(
                KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                    .setKeySize(256)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .build()
            )
            generateKey()
        }
    }

    private fun write(file: AtomicFile, content: ByteArray) {
        val output = file.startWrite()
        try {
            output.write(content)
            file.finishWrite(output)
        } catch (error: Exception) {
            file.failWrite(output)
            throw error
        }
    }
}
