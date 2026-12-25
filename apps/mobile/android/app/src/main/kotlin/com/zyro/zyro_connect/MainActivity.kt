package com.zyro.zyro_connect

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

class MainActivity : FlutterActivity() {
    private val CHANNEL = "com.zyro.connect/secure_keystore"
    private val KEY_ALIAS = "zyro_connect_master_aes_key_v1"
    private val PREFS_NAME = "zyro_encrypted_prefs_v1"

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, CHANNEL).setMethodCallHandler { call, result ->
            try {
                when (call.method) {
                    "put" -> {
                        val key = call.argument<String>("key") ?: return@setMethodCallHandler result.error("ARG", "Missing key", null)
                        val value = call.argument<String>("value") ?: return@setMethodCallHandler result.error("ARG", "Missing value", null)
                        putEncrypted(key, value)
                        result.success(true)
                    }
                    "get" -> {
                        val key = call.argument<String>("key") ?: return@setMethodCallHandler result.error("ARG", "Missing key", null)
                        result.success(getDecrypted(key))
                    }
                    "delete" -> {
                        val key = call.argument<String>("key") ?: return@setMethodCallHandler result.error("ARG", "Missing key", null)
                        getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit().remove(key).apply()
                        result.success(true)
                    }
                    "platformInfo" -> result.success("AndroidKeyStore (AES-256-GCM)")
                    else -> result.notImplemented()
                }
            } catch (e: Exception) {
                result.error("KEYSTORE_ERROR", e.message, null)
            }
        }
    }

    private fun getOrCreateMasterKey(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val existing = ks.getKey(KEY_ALIAS, null)
        if (existing is SecretKey) return existing

        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        gen.init(spec)
        return gen.generateKey()
    }

    private fun putEncrypted(name: String, plaintext: String) {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateMasterKey())
        val iv = cipher.iv
        val ciphertext = cipher.doFinal(plaintext.toByteArray(Charsets.UTF_8))
        val encoded = Base64.encodeToString(iv, Base64.NO_WRAP) + "." + Base64.encodeToString(ciphertext, Base64.NO_WRAP)
        getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit().putString(name, encoded).apply()
    }

    private fun getDecrypted(name: String): String? {
        val encoded = getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).getString(name, null) ?: return null
        val parts = encoded.split(".")
        if (parts.size != 2) return null
        val iv = Base64.decode(parts[0], Base64.NO_WRAP)
        val ciphertext = Base64.decode(parts[1], Base64.NO_WRAP)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, getOrCreateMasterKey(), GCMParameterSpec(128, iv))
        return String(cipher.doFinal(ciphertext), Charsets.UTF_8)
    }
}
