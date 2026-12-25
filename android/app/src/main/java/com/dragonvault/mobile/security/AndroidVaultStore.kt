package com.dragonvault.mobile.security

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import java.nio.ByteBuffer
import java.security.GeneralSecurityException
import java.security.SecureRandom
import java.util.UUID
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

data class CredentialSummary(
    val id: String,
    val title: String,
    val username: String,
    val url: String?,
)

data class Credential(
    val id: String,
    val title: String,
    val username: String,
    val url: String?,
    val password: String,
)

class InvalidVaultCredentialsException : Exception("Master password, authenticator code, or recovery code is invalid.")
class InvalidMfaCodeException(message: String) : Exception(message)

class AndroidVaultStore(
    context: Context,
    private val mfaSecretStore: AndroidMfaSecretStore,
) : SQLiteOpenHelper(context, DATABASE_NAME, null, DATABASE_VERSION) {
    private var vaultKey: ByteArray? = null

    override fun onConfigure(db: SQLiteDatabase) {
        super.onConfigure(db)
        db.setForeignKeyConstraintsEnabled(true)
        db.rawQuery("PRAGMA secure_delete = ON", null).use { it.moveToFirst() }
    }

    override fun onCreate(db: SQLiteDatabase) {
        db.execSQL(
            """
            CREATE TABLE vault_meta (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                salt BLOB NOT NULL,
                iterations INTEGER NOT NULL,
                wrapped_key BLOB NOT NULL,
                wrap_nonce BLOB NOT NULL,
                mfa_enabled INTEGER NOT NULL DEFAULT 0
            )
            """.trimIndent(),
        )
        db.execSQL(
            """
            CREATE TABLE entries (
                id TEXT PRIMARY KEY,
                payload_ciphertext BLOB NOT NULL,
                payload_nonce BLOB NOT NULL,
                updated_utc INTEGER NOT NULL
            )
            """.trimIndent(),
        )
        db.execSQL(
            """
            CREATE TABLE recovery_codes (
                hash TEXT PRIMARY KEY
            )
            """.trimIndent(),
        )
    }

    override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) {
        throw IllegalStateException("Unsupported Android vault schema upgrade.")
    }

    fun hasVault(): Boolean =
        readableDatabase.rawQuery("SELECT 1 FROM vault_meta WHERE id = 1", null).use { it.moveToFirst() }

    fun isMfaEnabled(): Boolean =
        readMetadata()?.mfaEnabled ?: false

    fun createVault(masterPassword: String) {
        require(masterPassword.isNotEmpty()) { "Master password is required." }
        check(!hasVault()) { "Vault already exists." }

        val random = SecureRandom()
        val salt = ByteArray(SALT_SIZE).also(random::nextBytes)
        val key = ByteArray(KEY_SIZE).also(random::nextBytes)
        val derivedKey = deriveKey(masterPassword, salt)
        var wrappedKey: ByteArray? = null
        var nonce: ByteArray? = null
        try {
            val cipher = Cipher.getInstance(AES_GCM)
            cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(derivedKey, AES))
            cipher.updateAAD(VAULT_KEY_AAD)
            wrappedKey = cipher.doFinal(key)
            nonce = cipher.iv

            val values = ContentValues().apply {
                put("id", 1)
                put("salt", salt)
                put("iterations", KDF_ITERATIONS)
                put("wrapped_key", wrappedKey)
                put("wrap_nonce", nonce)
                put("mfa_enabled", 0)
            }
            writableDatabase.insertOrThrow("vault_meta", null, values)
        } finally {
            salt.fill(0)
            key.fill(0)
            derivedKey.fill(0)
            wrappedKey?.fill(0)
            nonce?.fill(0)
        }
    }

    fun unlock(masterPassword: String, mfaCode: String?) {
        lock()
        val metadata = readMetadata() ?: throw IllegalStateException("Vault has not been initialized.")
        val derivedKey = deriveKey(masterPassword, metadata.salt, metadata.iterations)
        var unwrappedKey: ByteArray? = null
        var sessionAccepted = false
        try {
            try {
                val cipher = Cipher.getInstance(AES_GCM)
                cipher.init(
                    Cipher.DECRYPT_MODE,
                    SecretKeySpec(derivedKey, AES),
                    GCMParameterSpec(GCM_TAG_BITS, metadata.wrapNonce),
                )
                cipher.updateAAD(VAULT_KEY_AAD)
                unwrappedKey = cipher.doFinal(metadata.wrappedKey)
            } catch (_: AEADBadTagException) {
                throw InvalidVaultCredentialsException()
            } catch (ex: GeneralSecurityException) {
                throw InvalidVaultCredentialsException()
            }

            if (metadata.mfaEnabled && !verifySecondFactor(mfaCode)) {
                throw InvalidVaultCredentialsException()
            }

            vaultKey = unwrappedKey
            sessionAccepted = true
        } finally {
            metadata.salt.fill(0)
            metadata.wrappedKey.fill(0)
            metadata.wrapNonce.fill(0)
            derivedKey.fill(0)
            if (!sessionAccepted) unwrappedKey?.fill(0)
        }
    }

    fun lock() {
        vaultKey?.fill(0)
        vaultKey = null
    }

    fun listEntries(): List<CredentialSummary> {
        requireUnlocked()
        return readableDatabase.rawQuery(
            "SELECT id, payload_ciphertext, payload_nonce FROM entries",
            null,
        ).use { cursor ->
            buildList {
                while (cursor.moveToNext()) {
                    val id = cursor.getString(0)
                    val ciphertext = cursor.getBlob(1)
                    val nonce = cursor.getBlob(2)
                    val plaintext = decrypt(requireUnlocked(), id, ciphertext, nonce)
                    try {
                        val payload = decodePayload(plaintext)
                        add(CredentialSummary(id, payload.title, payload.username, payload.url))
                    } finally {
                        ciphertext.fill(0)
                        nonce.fill(0)
                        plaintext.fill(0)
                    }
                }
            }.sortedBy { it.title.lowercase() }
        }
    }

    fun getEntry(id: String): Credential? {
        val key = requireUnlocked()
        return readableDatabase.rawQuery(
            "SELECT id, payload_ciphertext, payload_nonce FROM entries WHERE id = ?",
            arrayOf(id),
        ).use { cursor ->
            if (!cursor.moveToFirst()) return null
            val ciphertext = cursor.getBlob(1)
            val nonce = cursor.getBlob(2)
            val plaintext = decrypt(key, id, ciphertext, nonce)
            try {
                val payload = decodePayload(plaintext)
                Credential(
                    id = cursor.getString(0),
                    title = payload.title,
                    username = payload.username,
                    url = payload.url,
                    password = payload.password,
                )
            } finally {
                ciphertext.fill(0)
                nonce.fill(0)
                plaintext.fill(0)
            }
        }
    }

    fun saveEntry(title: String, username: String, url: String?, password: String, id: String? = null) {
        val key = requireUnlocked()
        require(title.isNotBlank()) { "Title is required." }
        require(password.isNotEmpty()) { "Password is required." }

        val entryId = id ?: UUID.randomUUID().toString()
        val plaintext = encodePayload(title.trim(), username, url?.takeIf(String::isNotBlank), password)
        val cipher = Cipher.getInstance(AES_GCM)
        val ciphertext: ByteArray
        val nonce: ByteArray
        try {
            cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, AES))
            cipher.updateAAD(entryId.toByteArray(Charsets.UTF_8))
            ciphertext = cipher.doFinal(plaintext)
            nonce = cipher.iv
        } finally {
            plaintext.fill(0)
        }
        try {
            val values = ContentValues().apply {
                put("payload_ciphertext", ciphertext)
                put("payload_nonce", nonce)
                put("updated_utc", System.currentTimeMillis())
            }
            if (id == null) {
                values.put("id", entryId)
                writableDatabase.insertOrThrow("entries", null, values)
            } else {
                check(writableDatabase.update("entries", values, "id = ?", arrayOf(id)) == 1) {
                    "Credential no longer exists."
                }
            }
        } finally {
            ciphertext.fill(0)
            nonce.fill(0)
        }
    }

    fun deleteEntry(id: String) {
        requireUnlocked()
        writableDatabase.delete("entries", "id = ?", arrayOf(id))
    }

    fun enableMfa(secret: String, verificationCode: String): List<String> {
        requireUnlocked()
        check(!isMfaEnabled()) { "MFA is already enabled." }
        if (!Totp.verify(secret, verificationCode)) {
            throw InvalidMfaCodeException("The authenticator code is invalid. Check your device clock and try again.")
        }

        val recoveryCodes = RecoveryCodes.create()
        mfaSecretStore.write(secret)
        val db = writableDatabase
        db.beginTransaction()
        try {
            db.execSQL("UPDATE vault_meta SET mfa_enabled = 1 WHERE id = 1")
            db.delete("recovery_codes", null, null)
            recoveryCodes.forEach { code ->
                db.insertOrThrow(
                    "recovery_codes",
                    null,
                    ContentValues().apply { put("hash", RecoveryCodes.hash(code)) },
                )
            }
            db.setTransactionSuccessful()
        } finally {
            db.endTransaction()
        }
        return recoveryCodes
    }

    fun disableMfa(verificationCode: String) {
        requireUnlocked()
        if (!isMfaEnabled()) return

        val recoveryCodeUsed = consumeRecoveryCode(verificationCode)
        if (!recoveryCodeUsed) {
            val secret = mfaSecretStore.read()
            if (secret == null || !Totp.verify(secret, verificationCode)) {
                throw InvalidMfaCodeException("The authenticator or recovery code is invalid.")
            }
        }

        val db = writableDatabase
        db.beginTransaction()
        try {
            db.execSQL("UPDATE vault_meta SET mfa_enabled = 0 WHERE id = 1")
            db.delete("recovery_codes", null, null)
            db.setTransactionSuccessful()
        } finally {
            db.endTransaction()
        }
        mfaSecretStore.delete()
    }

    private fun verifySecondFactor(code: String?): Boolean {
        if (code.isNullOrBlank()) return false
        if (consumeRecoveryCode(code)) return true
        val secret = mfaSecretStore.read() ?: return false
        return Totp.verify(secret, code)
    }

    private fun consumeRecoveryCode(code: String): Boolean {
        val hash = try {
            RecoveryCodes.hash(code)
        } catch (_: IllegalArgumentException) {
            return false
        }
        return writableDatabase.delete("recovery_codes", "hash = ?", arrayOf(hash)) == 1
    }

    private fun readMetadata(): VaultMetadata? =
        readableDatabase.rawQuery(
            "SELECT salt, iterations, wrapped_key, wrap_nonce, mfa_enabled FROM vault_meta WHERE id = 1",
            null,
        ).use { cursor ->
            if (!cursor.moveToFirst()) return null
            VaultMetadata(
                salt = cursor.getBlob(0),
                iterations = cursor.getInt(1),
                wrappedKey = cursor.getBlob(2),
                wrapNonce = cursor.getBlob(3),
                mfaEnabled = cursor.getInt(4) != 0,
            )
        }

    private fun deriveKey(password: String, salt: ByteArray, iterations: Int = KDF_ITERATIONS): ByteArray {
        val chars = password.toCharArray()
        val spec = PBEKeySpec(chars, salt, iterations, KEY_SIZE * 8)
        return try {
            SecretKeyFactory.getInstance("PBKDF2WithHmacSHA512").generateSecret(spec).encoded
        } finally {
            spec.clearPassword()
            chars.fill('\u0000')
        }
    }

    private fun decrypt(key: ByteArray, id: String, ciphertext: ByteArray, nonce: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(AES_GCM)
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, AES), GCMParameterSpec(GCM_TAG_BITS, nonce))
        cipher.updateAAD(id.toByteArray(Charsets.UTF_8))
        return cipher.doFinal(ciphertext)
    }

    private fun encodePayload(title: String, username: String, url: String?, password: String): ByteArray {
        val titleBytes = title.toByteArray(Charsets.UTF_8)
        val usernameBytes = username.toByteArray(Charsets.UTF_8)
        val urlBytes = url?.toByteArray(Charsets.UTF_8)
        val passwordBytes = password.toByteArray(Charsets.UTF_8)
        try {
            val size = 4 + titleBytes.size + 4 + usernameBytes.size +
                4 + (urlBytes?.size ?: 0) + 4 + passwordBytes.size
            return ByteBuffer.allocate(size)
                .putLengthPrefixed(titleBytes)
                .putLengthPrefixed(usernameBytes)
                .putLengthPrefixed(urlBytes)
                .putLengthPrefixed(passwordBytes)
                .array()
        } finally {
            titleBytes.fill(0)
            usernameBytes.fill(0)
            urlBytes?.fill(0)
            passwordBytes.fill(0)
        }
    }

    private fun decodePayload(plaintext: ByteArray): EntryPayload {
        val buffer = ByteBuffer.wrap(plaintext)
        val title = requireNotNull(buffer.readLengthPrefixed())
        val username = requireNotNull(buffer.readLengthPrefixed())
        val url = buffer.readLengthPrefixed(nullable = true)
        val password = requireNotNull(buffer.readLengthPrefixed())
        require(!buffer.hasRemaining()) { "Encrypted credential data is invalid." }
        return EntryPayload(title, username, url, password)
    }

    private fun ByteBuffer.putLengthPrefixed(value: ByteArray?): ByteBuffer {
        putInt(value?.size ?: -1)
        if (value != null) put(value)
        return this
    }

    private fun ByteBuffer.readLengthPrefixed(nullable: Boolean = false): String? {
        require(remaining() >= Int.SIZE_BYTES) { "Encrypted credential data is invalid." }
        val length = int
        if (length == -1 && nullable) return null
        require(length >= 0 && length <= MAX_FIELD_BYTES && remaining() >= length) {
            "Encrypted credential data is invalid."
        }
        val bytes = ByteArray(length)
        get(bytes)
        return try {
            String(bytes, Charsets.UTF_8)
        } finally {
            bytes.fill(0)
        }
    }

    private fun requireUnlocked(): ByteArray =
        vaultKey ?: throw IllegalStateException("Unlock the vault first.")

    private data class VaultMetadata(
        val salt: ByteArray,
        val iterations: Int,
        val wrappedKey: ByteArray,
        val wrapNonce: ByteArray,
        val mfaEnabled: Boolean,
    )

    private data class EntryPayload(
        val title: String,
        val username: String,
        val url: String?,
        val password: String,
    )

    private companion object {
        const val DATABASE_NAME = "dragonvault.db"
        const val DATABASE_VERSION = 1
        const val AES = "AES"
        const val AES_GCM = "AES/GCM/NoPadding"
        const val KDF_ITERATIONS = 600_000
        const val KEY_SIZE = 32
        const val SALT_SIZE = 32
        const val MAX_FIELD_BYTES = 1_048_576
        const val GCM_TAG_BITS = 128
        val VAULT_KEY_AAD = "vault_meta:v1".toByteArray(Charsets.UTF_8)
    }
}
