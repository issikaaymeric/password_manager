package com.dragonvault.mobile.security

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.nio.ByteBuffer
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

class AndroidMfaSecretStore(context: Context) {
    private val preferences = context.getSharedPreferences("dragonvault_mfa", Context.MODE_PRIVATE)

    fun read(): String? {
        val payloadText = preferences.getString(PREFERENCE_KEY, null) ?: return null
        val payload = Base64.decode(payloadText, Base64.NO_WRAP)
        require(payload.size > IV_SIZE) { "Stored MFA secret is invalid." }

        val iv = payload.copyOfRange(0, IV_SIZE)
        val encrypted = payload.copyOfRange(IV_SIZE, payload.size)
        try {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, getOrCreateKey(), GCMParameterSpec(TAG_BITS, iv))
            val plaintext = cipher.doFinal(encrypted)
            return try {
                String(plaintext, Charsets.UTF_8)
            } finally {
                plaintext.fill(0)
            }
        } finally {
            payload.fill(0)
            iv.fill(0)
            encrypted.fill(0)
        }
    }

    fun write(secret: String) {
        val plaintext = secret.toByteArray(Charsets.UTF_8)
        try {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
            val encrypted = cipher.doFinal(plaintext)
            val payload = ByteBuffer.allocate(cipher.iv.size + encrypted.size)
                .put(cipher.iv)
                .put(encrypted)
                .array()
            try {
                check(preferences.edit().putString(PREFERENCE_KEY, Base64.encodeToString(payload, Base64.NO_WRAP)).commit()) {
                    "Could not store the MFA secret."
                }
            } finally {
                cipher.iv.fill(0)
                encrypted.fill(0)
                payload.fill(0)
            }
        } finally {
            plaintext.fill(0)
        }
    }

    fun delete() {
        check(preferences.edit().remove(PREFERENCE_KEY).commit()) {
            "Could not delete the stored MFA secret."
        }
        val keyStore = KeyStore.getInstance(ANDROID_KEY_STORE).apply { load(null) }
        keyStore.deleteEntry(KEY_ALIAS)
    }

    private fun getOrCreateKey(): SecretKey {
        val keyStore = KeyStore.getInstance(ANDROID_KEY_STORE).apply { load(null) }
        (keyStore.getKey(KEY_ALIAS, null) as? SecretKey)?.let { return it }

        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEY_STORE)
        generator.init(
            KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true)
                .build(),
        )
        return generator.generateKey()
    }

    private companion object {
        const val ANDROID_KEY_STORE = "AndroidKeyStore"
        const val KEY_ALIAS = "dragonvault.mfa.secret.v1"
        const val PREFERENCE_KEY = "encrypted_secret"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val IV_SIZE = 12
        const val TAG_BITS = 128
    }
}
