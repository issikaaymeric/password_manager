package com.dragonvault.mobile.security

import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

object Totp {
    private const val ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    private const val STEP_SECONDS = 30L

    fun createSecret(): String {
        val bytes = ByteArray(20)
        SecureRandom().nextBytes(bytes)
        return try {
            encodeBase32(bytes)
        } finally {
            bytes.fill(0)
        }
    }

    fun codeAt(secret: String, unixSeconds: Long): String {
        val key = decodeBase32(secret)
        val counter = ByteBuffer.allocate(Long.SIZE_BYTES)
            .putLong(unixSeconds / STEP_SECONDS)
            .array()
        var hash: ByteArray? = null
        try {
            val mac = Mac.getInstance("HmacSHA1")
            mac.init(SecretKeySpec(key, "HmacSHA1"))
            hash = mac.doFinal(counter)
            val offset = hash.last().toInt() and 0x0f
            val binary = ((hash[offset].toInt() and 0x7f) shl 24) or
                ((hash[offset + 1].toInt() and 0xff) shl 16) or
                ((hash[offset + 2].toInt() and 0xff) shl 8) or
                (hash[offset + 3].toInt() and 0xff)
            return (binary % 1_000_000).toString().padStart(6, '0')
        } finally {
            key.fill(0)
            counter.fill(0)
            hash?.fill(0)
        }
    }

    fun verify(secret: String, code: String?, nowMillis: Long = System.currentTimeMillis()): Boolean {
        if (code == null || code.length != 6 || code.any { it !in '0'..'9' }) return false

        val nowSeconds = nowMillis / 1000
        val supplied = code.toByteArray(Charsets.US_ASCII)
        try {
            for (offset in -1L..1L) {
                val expected = codeAt(secret, nowSeconds + offset * STEP_SECONDS)
                    .toByteArray(Charsets.US_ASCII)
                try {
                    if (MessageDigest.isEqual(expected, supplied)) return true
                } finally {
                    expected.fill(0)
                }
            }
            return false
        } finally {
            supplied.fill(0)
        }
    }

    fun encodeBase32(bytes: ByteArray): String {
        val output = StringBuilder((bytes.size * 8 + 4) / 5)
        var buffer = 0
        var bitsInBuffer = 0

        bytes.forEach { value ->
            buffer = (buffer shl 8) or (value.toInt() and 0xff)
            bitsInBuffer += 8
            while (bitsInBuffer >= 5) {
                bitsInBuffer -= 5
                output.append(ALPHABET[(buffer shr bitsInBuffer) and 0x1f])
            }
            buffer = buffer and ((1 shl bitsInBuffer) - 1)
        }

        if (bitsInBuffer > 0) output.append(ALPHABET[(buffer shl (5 - bitsInBuffer)) and 0x1f])
        return output.toString()
    }

    private fun decodeBase32(value: String): ByteArray {
        val normalized = value.trim().trimEnd('=').uppercase()
        val output = ByteArray(normalized.length * 5 / 8)
        require(output.size >= 16) { "The TOTP secret is too short." }
        var buffer = 0
        var bitsInBuffer = 0
        var index = 0

        normalized.forEach { character ->
            val digit = ALPHABET.indexOf(character)
            require(digit >= 0) { "The TOTP secret is not valid Base32." }
            buffer = (buffer shl 5) or digit
            bitsInBuffer += 5
            if (bitsInBuffer >= 8) {
                bitsInBuffer -= 8
                output[index++] = (buffer shr bitsInBuffer).toByte()
            }
            buffer = buffer and ((1 shl bitsInBuffer) - 1)
        }

        require(index == output.size) { "The TOTP secret has an invalid Base32 length." }
        return output
    }
}

object RecoveryCodes {
    const val COUNT = 10
    private const val CODE_BYTES = 8

    fun create(): List<String> {
        val random = ByteArray(CODE_BYTES)
        val generator = SecureRandom()
        return try {
            List(COUNT) {
                generator.nextBytes(random)
                random.joinToString("") { byte -> "%02X".format(byte.toInt() and 0xff) }
                    .chunked(4)
                    .joinToString("-")
            }
        } finally {
            random.fill(0)
        }
    }

    fun hash(code: String): String {
        val normalized = normalize(code)
        require(normalized.length == CODE_BYTES * 2 && normalized.all { it.digitToIntOrNull(16) != null }) {
            "Recovery code is invalid."
        }
        val bytes = normalized.toByteArray(Charsets.US_ASCII)
        return try {
            MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02X".format(it.toInt() and 0xff) }
        } finally {
            bytes.fill(0)
        }
    }

    fun consume(code: String, hashes: List<String>): List<String>? {
        val candidate = try {
            hash(code)
        } catch (_: IllegalArgumentException) {
            return null
        }
        val index = hashes.indexOfFirst { stored ->
            val left = candidate.toByteArray(Charsets.US_ASCII)
            val right = stored.toByteArray(Charsets.US_ASCII)
            try {
                MessageDigest.isEqual(left, right)
            } finally {
                left.fill(0)
                right.fill(0)
            }
        }
        return if (index < 0) null else hashes.filterIndexed { itemIndex, _ -> itemIndex != index }
    }

    private fun normalize(code: String): String =
        code.replace("-", "").replace(" ", "").trim().uppercase()
}
