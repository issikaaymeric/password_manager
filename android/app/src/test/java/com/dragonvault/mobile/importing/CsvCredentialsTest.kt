package com.dragonvault.mobile.importing

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class CsvCredentialsTest {
    @Test
    fun parsesQuotedFieldsAndSkipsRowsWithoutPasswords() {
        val csv = "name,login,password,website\r\n" +
            "\"Work, email\",amy,\"line one\nline \"\"two\"\"\",https://example.com\r\n" +
            "Missing password,bob,,\r\n"

        val result = CsvCredentials.parse(csv)

        assertEquals(
            listOf(CsvCredential("Work, email", "amy", "https://example.com", "line one\nline \"two\"")),
            result.credentials,
        )
        assertEquals(1, result.skippedRows)
    }

    @Test
    fun rejectsUnterminatedQuotedFields() {
        assertThrows(IllegalArgumentException::class.java) {
            CsvCredentials.parse("title,password\nExample,\"unfinished")
        }
    }
}
