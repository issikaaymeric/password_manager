package com.dragonvault.mobile.importing

data class CsvCredential(val title: String, val username: String, val url: String?, val password: String)
data class CsvImportResult(val credentials: List<CsvCredential>, val skippedRows: Int)

object CsvCredentials {
    fun parse(csv: String): CsvImportResult {
        val rows = parseRows(csv)
        require(rows.isNotEmpty()) { "The CSV file is empty." }

        val headers = rows.first().map { it.trim().removePrefix("\uFEFF").lowercase() }
        val titleIndex = headers.firstIndexOfAny("title", "name")
        val usernameIndex = headers.firstIndexOfAny("username", "user name", "login", "login_username")
        val urlIndex = headers.firstIndexOfAny("url", "website", "website url", "login_uri")
        val passwordIndex = headers.firstIndexOfAny("password", "secret", "login_password")
        require(titleIndex >= 0 && passwordIndex >= 0) {
            "The CSV must contain a title/name column and a password column."
        }

        val credentials = mutableListOf<CsvCredential>()
        var skipped = 0
        rows.drop(1).forEachIndexed { index, row ->
            require(row.size == headers.size) {
                "The CSV row ${index + 2} has an unexpected number of fields."
            }
            val title = row[titleIndex].trim()
            val password = row[passwordIndex]
            if (title.isBlank() || password.isEmpty()) {
                skipped++
                return@forEachIndexed
            }

            credentials += CsvCredential(
                title = title,
                username = if (usernameIndex >= 0) row[usernameIndex] else "",
                url = if (urlIndex >= 0) row[urlIndex].takeIf(String::isNotBlank) else null,
                password = password,
            )
        }
        return CsvImportResult(credentials, skipped)
    }

    private fun parseRows(csv: String): List<List<String>> {
        val rows = mutableListOf<List<String>>()
        var row = mutableListOf<String>()
        val field = StringBuilder()
        var inQuotes = false
        var fieldStarted = false
        var index = 0

        fun finishField() {
            row += field.toString()
            field.setLength(0)
            fieldStarted = false
        }

        fun finishRow() {
            finishField()
            if (row.any(String::isNotEmpty)) rows += row
            row = mutableListOf()
        }

        while (index < csv.length) {
            val character = csv[index]
            if (inQuotes) {
                if (character == '"' && index + 1 < csv.length && csv[index + 1] == '"') {
                    field.append('"')
                    index += 1
                } else if (character == '"') {
                    inQuotes = false
                } else {
                    field.append(character)
                }
            } else {
                when (character) {
                    '"' -> {
                        require(!fieldStarted) { "The CSV contains invalid quoting near line ${rows.size + 1}." }
                        inQuotes = true
                        fieldStarted = true
                    }
                    ',' -> finishField()
                    '\r', '\n' -> {
                        finishRow()
                        if (character == '\r' && index + 1 < csv.length && csv[index + 1] == '\n') index += 1
                    }
                    else -> {
                        field.append(character)
                        fieldStarted = true
                    }
                }
            }
            index += 1
        }

        require(!inQuotes) { "The CSV contains an unterminated quoted field." }
        if (field.isNotEmpty() || fieldStarted || row.isNotEmpty()) finishRow()
        return rows
    }

    private fun List<String>.firstIndexOfAny(vararg names: String): Int =
        indexOfFirst { it in names }
}
