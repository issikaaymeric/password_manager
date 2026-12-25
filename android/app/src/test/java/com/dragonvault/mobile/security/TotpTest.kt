package com.dragonvault.mobile.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class TotpTest {
    @Test
    fun matchesRfc6238SixDigitVector() {
        val secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        assertEquals("287082", Totp.codeAt(secret, 59))
        assertTrue(Totp.verify(secret, "287082", nowMillis = 59_000))
        assertFalse(Totp.verify(secret, "287082", nowMillis = 180_000))
    }

    @Test
    fun recoveryCodesAreUniqueAndSingleUse() {
        val codes = RecoveryCodes.create()
        assertEquals(RecoveryCodes.COUNT, codes.toSet().size)

        val hashes = codes.map(RecoveryCodes::hash)
        assertEquals(hashes.size - 1, RecoveryCodes.consume(codes.first(), hashes)?.size)
        assertEquals(null, RecoveryCodes.consume(codes.first(), hashes.drop(1)))
    }
}
