package com.dragonvault.mobile

import android.app.Activity
import android.app.AlertDialog
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.InputType
import android.text.TextUtils
import android.text.TextWatcher
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.ViewOutlineProvider
import android.view.WindowInsets
import android.widget.Button
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.PopupMenu
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import com.dragonvault.mobile.importing.CsvCredentials
import com.dragonvault.mobile.security.AndroidMfaSecretStore
import com.dragonvault.mobile.security.AndroidVaultStore
import com.dragonvault.mobile.security.Credential
import com.dragonvault.mobile.security.CredentialSummary
import com.dragonvault.mobile.security.InvalidMfaCodeException
import com.dragonvault.mobile.security.Totp
import java.io.IOException

class MainActivity : Activity() {
    private lateinit var vault: AndroidVaultStore
    private var exportContent: String? = null
    private var searchQuery = ""

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val secretStore = AndroidMfaSecretStore(this)
        vault = AndroidVaultStore(this, secretStore)
        showVaultGate()
    }

    override fun onDestroy() {
        if (::vault.isInitialized) vault.lock()
        super.onDestroy()
    }

    @Deprecated("Use the system document picker result")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (resultCode != RESULT_OK || data?.data == null) {
            if (requestCode == REQUEST_EXPORT) exportContent = null
            return
        }
        when (requestCode) {
            REQUEST_IMPORT -> importCsv(data.data!!)
            REQUEST_EXPORT -> exportCsv(data.data!!)
        }
    }

    private fun showVaultGate() {
        val layout = screenLayout()
        layout.addView(brandHeader())
        val hasVault = vault.hasVault()
        val mfaEnabled = hasVault && vault.isMfaEnabled()
        val card = cardLayout()
        card.addView(label(if (hasVault) "Welcome back" else "Create your vault", 22f, medium = true))
        card.addView(
            label(
                if (hasVault) "Enter your master password to unlock your credentials."
                else "Choose a master password to protect this device's vault.",
                14f,
                color = COLOR_SECONDARY_TEXT,
            ),
        )
        val password = input("Master password", password = true)
        card.addView(password)
        val mfaCode = if (mfaEnabled) {
            input("Authenticator or recovery code")
        } else {
            null
        }
        mfaCode?.let(card::addView)

        card.addView(button(if (hasVault) "Unlock vault" else "Create vault", primary = true) {
            try {
                if (hasVault) {
                    vault.unlock(password.text.toString(), mfaCode?.text?.toString())
                } else {
                    vault.createVault(password.text.toString())
                    vault.unlock(password.text.toString(), null)
                }
                password.text.clear()
                mfaCode?.text?.clear()
                renderVault()
            } catch (ex: Exception) {
                showMessage("Could not open vault", ex.message ?: "Please check your details and try again.")
            }
        })
        layout.addView(card)
        layout.addView(
            label(
                "Your vault is encrypted and stored only on this device.",
                13f,
                color = COLOR_SECONDARY_TEXT,
            ),
        )
        setScreenContent(scroll(layout))
    }

    private fun renderVault() {
        val layout = screenLayout()
        val header = brandHeader()
        header.addView(toolbarAction("...", "More actions") { showActionsMenu(it) })
        layout.addView(header)
        layout.addView(button("Add credential", primary = true) { showCredentialDialog(null) })
        layout.addView(label("Saved credentials", 19f, medium = true))
        val entries = vault.listEntries()
        val listContent = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        layout.addView(searchBar { query -> renderCredentialList(listContent, entries, query) })
        val listScroll = ScrollView(this).apply {
            addView(listContent)
            clipToPadding = false
            isFillViewport = true
        }
        layout.addView(
            listScroll,
            LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f),
        )
        renderCredentialList(listContent, entries, searchQuery)
        setScreenContent(layout)
    }

    private fun renderCredentialList(
        container: LinearLayout,
        entries: List<CredentialSummary>,
        query: String,
    ) {
        container.removeAllViews()
        val normalizedQuery = query.trim()
        val visibleEntries = if (normalizedQuery.isEmpty()) {
            entries
        } else {
            entries.filter { entry ->
                listOf(entry.title, entry.username, entry.url.orEmpty())
                    .any { it.contains(normalizedQuery, ignoreCase = true) }
            }
        }

        if (visibleEntries.isEmpty()) {
            val emptyMessage = if (normalizedQuery.isEmpty()) "No credentials yet" else "No matching credentials"
            container.addView(
                label(
                    emptyMessage,
                    17f,
                    color = COLOR_SECONDARY_TEXT,
                ).apply {
                    gravity = Gravity.CENTER
                    setPadding(dp(12), dp(24), dp(12), dp(12))
                },
            )
            container.addView(button("Add credential", primary = true) { showCredentialDialog(null) })
            return
        }

        visibleEntries.forEach { entry -> container.addView(credentialCard(entry)) }
    }

    private fun credentialCard(entry: CredentialSummary): LinearLayout {
        val card = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(12), dp(10), dp(10), dp(10))
            background = roundedBackground(Color.WHITE, COLOR_CARD_BORDER, 16)
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { bottomMargin = dp(8) }
        }

        val palette = BADGE_COLORS[(entry.id.hashCode() and Int.MAX_VALUE) % BADGE_COLORS.size]
        card.addView(TextView(this).apply {
            text = entry.title.trim().firstOrNull()?.uppercaseChar()?.toString() ?: "#"
            textSize = 17f
            typeface = Typeface.create("sans-serif-medium", Typeface.NORMAL)
            gravity = Gravity.CENTER
            setTextColor(palette.second)
            background = GradientDrawable().apply {
                shape = GradientDrawable.OVAL
                setColor(palette.first)
            }
            layoutParams = LinearLayout.LayoutParams(dp(42), dp(42)).apply {
                marginEnd = dp(10)
            }
            contentDescription = "Credential icon for ${entry.title}"
        })

        val details = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }
        details.addView(label(entry.title, 15f, medium = true).apply {
            maxLines = 1
            ellipsize = TextUtils.TruncateAt.END
        })
        if (entry.username.isNotBlank()) {
            details.addView(label(entry.username, 13f, color = COLOR_SECONDARY_TEXT).apply {
                maxLines = 1
                ellipsize = TextUtils.TruncateAt.END
            })
        }
        entry.url?.takeIf(String::isNotBlank)?.let { url ->
            details.addView(label(url, 12f, color = COLOR_SECONDARY_TEXT).apply {
                maxLines = 1
                ellipsize = TextUtils.TruncateAt.END
            })
        }
        card.addView(details)

        val actions = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { marginStart = dp(6) }
        }
        if (entry.username.isNotBlank()) {
            actions.addView(quickAction("@", "Copy username") { copyToClipboard("Username", entry.username) })
        }
        actions.addView(quickAction("P", "Copy password") {
            val credential = vault.getEntry(entry.id)
                ?: return@quickAction showMessage("Credential unavailable", "This entry no longer exists.")
            copyToClipboard("Password", credential.password)
        })
        actions.addView(quickAction("✎", "View or edit ${entry.title}") {
            val credential = vault.getEntry(entry.id)
                ?: return@quickAction showMessage("Credential unavailable", "This entry no longer exists.")
            showCredentialDialog(credential)
        })
        actions.addView(quickAction("...", "More credential actions") {
            showCredentialActionsMenu(it, entry)
        })
        card.addView(actions)
        return card
    }

    private fun showCredentialDialog(existing: Credential?) {
        val layout = verticalLayout()
        val title = input("Title").apply { setText(existing?.title.orEmpty()) }
        val username = input("Username").apply { setText(existing?.username.orEmpty()) }
        val url = input("Website URL").apply { setText(existing?.url.orEmpty()) }
        val password = input("Password", password = true).apply { setText(existing?.password.orEmpty()) }
        layout.addView(title)
        layout.addView(username)
        layout.addView(url)
        layout.addView(password)

        AlertDialog.Builder(this)
            .setTitle(if (existing == null) "Add credential" else "Edit credential")
            .setView(layout)
            .setNegativeButton("Cancel", null)
            .setPositiveButton("Save", null)
            .create()
            .also { dialog ->
                dialog.setOnShowListener {
                    dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener {
                        try {
                            vault.saveEntry(
                                title = title.text.toString(),
                                username = username.text.toString(),
                                url = url.text.toString(),
                                password = password.text.toString(),
                                id = existing?.id,
                            )
                            dialog.dismiss()
                            if (existing == null) searchQuery = ""
                            renderVault()
                        } catch (ex: Exception) {
                            showMessage("Could not save credential", ex.message ?: "Please check the values and try again.")
                        }
                    }
                }
                dialog.show()
            }
    }

    private fun showMfaEnrollment() {
        if (vault.isMfaEnabled()) return
        val secret = Totp.createSecret()
        val label = Uri.encode("DragonVault:Android vault")
        val uri =
            "otpauth://totp/$label?secret=$secret&issuer=DragonVault&algorithm=SHA1&digits=6&period=30"
        val layout = verticalLayout()
        layout.addView(label("Add this secret to your authenticator app:", 16f))
        layout.addView(selectableText(secret))
        layout.addView(label("Authenticator setup URI:", 14f))
        layout.addView(selectableText(uri))
        val code = input("6-digit authenticator code")
        layout.addView(code)
        val dialog = AlertDialog.Builder(this)
            .setTitle("Set up MFA")
            .setView(scroll(layout))
            .setNegativeButton("Cancel", null)
            .setPositiveButton("Verify and enable", null)
            .create()

        dialog.setOnShowListener {
            dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener {
                try {
                    val recoveryCodes = vault.enableMfa(secret, code.text.toString())
                    dialog.dismiss()
                    showRecoveryCodes(recoveryCodes)
                } catch (ex: InvalidMfaCodeException) {
                    showMessage("Could not enable MFA", ex.message ?: "The authenticator code is invalid.")
                } catch (ex: Exception) {
                    showMessage("Could not enable MFA", ex.message ?: "Please try again.")
                }
            }
        }
        dialog.show()
    }

    private fun showRecoveryCodes(codes: List<String>) {
        val text = "Save these one-time recovery codes somewhere safe. Each code can be used once.\n\n" +
            codes.joinToString("\n")
        val content = verticalLayout().apply {
            addView(TextView(this@MainActivity).apply {
                this.text = text
                setTextIsSelectable(true)
            })
        }
        AlertDialog.Builder(this)
            .setTitle("MFA enabled")
            .setView(scroll(content))
            .setCancelable(false)
            .setPositiveButton("I saved these codes") { _, _ -> renderVault() }
            .show()
    }

    private fun showDisableMfaDialog() {
        val code = input("Authenticator or recovery code")
        AlertDialog.Builder(this)
            .setTitle("Disable MFA")
            .setMessage("Verify your identity to turn off multi-factor authentication.")
            .setView(code)
            .setNegativeButton("Cancel", null)
            .setPositiveButton("Disable", null)
            .create()
            .also { dialog ->
                dialog.setOnShowListener {
                    dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener {
                        try {
                            vault.disableMfa(code.text.toString())
                            dialog.dismiss()
                            renderVault()
                        } catch (ex: InvalidMfaCodeException) {
                            showMessage("Could not disable MFA", ex.message ?: "The verification code is invalid.")
                        } catch (ex: Exception) {
                            showMessage("Could not disable MFA", ex.message ?: "Please try again.")
                        }
                    }
                }
                dialog.show()
            }
    }

    private fun chooseImportFile() {
        startActivityForResult(
            Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                addCategory(Intent.CATEGORY_OPENABLE)
                type = "text/*"
            },
            REQUEST_IMPORT,
        )
    }

    private fun importCsv(uri: Uri) {
        var imported = 0
        try {
            val content = contentResolver.openInputStream(uri)?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }
                ?: throw IOException("Could not open the selected CSV file.")
            val result = CsvCredentials.parse(content)
            result.credentials.forEach { credential ->
                vault.saveEntry(credential.title, credential.username, credential.url, credential.password)
                imported++
            }
            renderVault()
            showMessage(
                "CSV import complete",
                "Imported $imported credential(s). Skipped ${result.skippedRows} unusable row(s).",
            )
        } catch (ex: Exception) {
            showMessage(
                "CSV import failed",
                "${ex.message ?: "Could not read the selected file."}\n\nImported before the error: $imported.",
            )
        }
    }

    private fun confirmExport() {
        AlertDialog.Builder(this)
            .setTitle("Export credentials?")
            .setMessage("The CSV will contain passwords in plain text. Store and share the file carefully.")
            .setNegativeButton("Cancel", null)
            .setPositiveButton("Choose file") { _, _ ->
                exportContent = createCsvExport()
                startActivityForResult(
                    Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
                        addCategory(Intent.CATEGORY_OPENABLE)
                        type = "text/csv"
                        putExtra(Intent.EXTRA_TITLE, "dragonvault-credentials.csv")
                    },
                    REQUEST_EXPORT,
                )
            }
            .show()
    }

    private fun createCsvExport(): String {
        val entries = vault.listEntries().map { entry ->
            vault.getEntry(entry.id) ?: error("Credential no longer exists: ${entry.id}")
        }
        return buildString {
            appendLine("title,username,url,password")
            entries.forEach { entry ->
                appendLine(
                    listOf(entry.title, entry.username, entry.url.orEmpty(), entry.password)
                        .joinToString(",") { csvEscape(it) },
                )
            }
        }
    }

    private fun exportCsv(uri: Uri) {
        val content = exportContent ?: return
        try {
            contentResolver.openOutputStream(uri)?.bufferedWriter(Charsets.UTF_8)?.use { it.write(content) }
                ?: throw IOException("Could not open the selected file.")
            showMessage("CSV export complete", "Credentials were exported. The file contains plain-text passwords.")
        } catch (ex: Exception) {
            showMessage("CSV export failed", ex.message ?: "Could not write the selected file.")
        } finally {
            exportContent = null
        }
    }

    private fun csvEscape(value: String): String =
        "\"${value.replace("\"", "\"\"")}\""

    private fun showMessage(title: String, message: String) {
        AlertDialog.Builder(this)
            .setTitle(title)
            .setMessage(message)
            .setPositiveButton("OK", null)
            .show()
    }

    private fun showActionsMenu(anchor: View) {
        val menu = PopupMenu(this, anchor)
        menu.menu.add(0, MENU_IMPORT, 0, "Import CSV")
        menu.menu.add(0, MENU_EXPORT, 1, "Export CSV")
        menu.menu.add(
            0,
            MENU_MFA,
            2,
            if (vault.isMfaEnabled()) "Disable MFA" else "Set up MFA",
        )
        menu.menu.add(0, MENU_LOCK, 3, "Lock vault")
        menu.setOnMenuItemClickListener { item ->
            when (item.itemId) {
                MENU_IMPORT -> chooseImportFile()
                MENU_EXPORT -> confirmExport()
                MENU_MFA -> if (vault.isMfaEnabled()) showDisableMfaDialog() else showMfaEnrollment()
                MENU_LOCK -> {
                    vault.lock()
                    searchQuery = ""
                    showVaultGate()
                }
            }
            true
        }
        menu.show()
    }

    private fun showCredentialActionsMenu(anchor: View, entry: CredentialSummary) {
        val menu = PopupMenu(this, anchor)
        menu.menu.add(0, MENU_EDIT_CREDENTIAL, 0, "View / edit")
        menu.menu.add(0, MENU_DELETE_CREDENTIAL, 1, "Delete")
        menu.setOnMenuItemClickListener { item ->
            when (item.itemId) {
                MENU_EDIT_CREDENTIAL -> openCredential(entry)
                MENU_DELETE_CREDENTIAL -> confirmDelete(entry)
            }
            true
        }
        menu.show()
    }

    private fun openCredential(entry: CredentialSummary) {
        val credential = vault.getEntry(entry.id)
        if (credential == null) {
            showMessage("Credential unavailable", "This entry no longer exists.")
        } else {
            showCredentialDialog(credential)
        }
    }

    private fun confirmDelete(entry: CredentialSummary) {
        AlertDialog.Builder(this)
            .setTitle("Delete credential?")
            .setMessage("Delete \"${entry.title}\"? This action cannot be undone.")
            .setNegativeButton("Cancel", null)
            .setPositiveButton("Delete") { _, _ ->
                vault.deleteEntry(entry.id)
                renderVault()
            }
            .show()
    }

    private fun copyToClipboard(label: String, value: String) {
        val clipboard = getSystemService(CLIPBOARD_SERVICE) as ClipboardManager
        val clipLabel = "DragonVault:$label:${System.nanoTime()}"
        clipboard.setPrimaryClip(ClipData.newPlainText(clipLabel, value))
        Toast.makeText(this, "$label copied. Clipboard clears in 30 seconds.", Toast.LENGTH_SHORT).show()
        Handler(Looper.getMainLooper()).postDelayed({
            if (clipboard.primaryClipDescription?.label == clipLabel) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    clipboard.clearPrimaryClip()
                } else {
                    clipboard.setPrimaryClip(ClipData.newPlainText("", ""))
                }
            }
        }, CLIPBOARD_CLEAR_DELAY_MS)
    }

    private fun screenLayout(): LinearLayout =
        verticalLayout().apply { setBackgroundColor(COLOR_BACKGROUND) }

    private fun verticalLayout(): LinearLayout =
        LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(20), dp(20), dp(20))
        }

    private fun cardLayout(): LinearLayout =
        verticalLayout().apply {
            setPadding(dp(18), dp(16), dp(18), dp(16))
            background = roundedBackground(Color.WHITE, COLOR_CARD_BORDER, 20)
            elevation = 0f
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply {
                bottomMargin = dp(12)
            }
        }

    private fun brandHeader(): LinearLayout {
        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(0, 0, 0, dp(12))
        }
        header.addView(ImageView(this).apply {
            contentDescription = "DragonVault logo"
            setImageResource(R.drawable.dragonvault_logo)
            scaleType = ImageView.ScaleType.FIT_CENTER
            background = roundedBackground(COLOR_LOGO_BACKGROUND, null, 12)
            clipToOutline = true
            outlineProvider = ViewOutlineProvider.BACKGROUND
            layoutParams = LinearLayout.LayoutParams(dp(44), dp(44)).apply {
                marginEnd = dp(10)
            }
        })
        header.addView(LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
            addView(label("DragonVault", 18f, medium = true))
            addView(label("Private by design", 12f, color = COLOR_SECONDARY_TEXT))
        })
        return header
    }

    private fun toolbarAction(text: String, description: String, action: (View) -> Unit): TextView =
        TextView(this).apply {
            this.text = text
            contentDescription = description
            textSize = 20f
            gravity = Gravity.CENTER
            setTextColor(COLOR_TEXT)
            background = roundedBackground(Color.WHITE, COLOR_CARD_BORDER, 12)
            isClickable = true
            isFocusable = true
            layoutParams = LinearLayout.LayoutParams(dp(42), dp(42))
            setOnClickListener { action(it) }
        }

    private fun quickAction(text: String, description: String, action: (View) -> Unit): TextView =
        TextView(this).apply {
            this.text = text
            contentDescription = description
            tooltipText = description
            textSize = 12f
            gravity = Gravity.CENTER
            setTextColor(COLOR_ACCENT)
            background = roundedBackground(Color.WHITE, COLOR_CARD_BORDER, 10)
            isClickable = true
            isFocusable = true
            minimumWidth = dp(if (text == "...") 30 else 28)
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                dp(34),
            ).apply { marginStart = dp(2) }
            setPadding(dp(1), 0, dp(1), 0)
            setOnClickListener { action(it) }
        }

    private fun searchBar(onQueryChanged: (String) -> Unit): View {
        val container = FrameLayout(this).apply {
            background = roundedBackground(Color.WHITE, COLOR_INPUT_BORDER, 14)
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                dp(50),
            ).apply { bottomMargin = dp(8) }
        }
        val search = EditText(this).apply {
            hint = "Search title, username, or URL..."
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            imeOptions = android.view.inputmethod.EditorInfo.IME_ACTION_SEARCH
            setSingleLine(true)
            textSize = 14f
            setTextColor(COLOR_TEXT)
            setHintTextColor(COLOR_SECONDARY_TEXT)
            background = null
            setPadding(dp(14), 0, dp(48), 0)
            setText(searchQuery)
            layoutParams = FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT,
            )
        }
        val clear = TextView(this).apply {
            text = "×"
            contentDescription = "Clear search"
            textSize = 22f
            gravity = Gravity.CENTER
            setTextColor(COLOR_SECONDARY_TEXT)
            visibility = if (searchQuery.isEmpty()) View.GONE else View.VISIBLE
            isClickable = true
            isFocusable = true
            layoutParams = FrameLayout.LayoutParams(dp(44), ViewGroup.LayoutParams.MATCH_PARENT, Gravity.END)
        }
        clear.setOnClickListener { search.text.clear() }
        search.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(text: CharSequence?, start: Int, count: Int, after: Int) = Unit

            override fun onTextChanged(text: CharSequence?, start: Int, before: Int, count: Int) {
                searchQuery = text?.toString().orEmpty()
                clear.visibility = if (searchQuery.isEmpty()) View.GONE else View.VISIBLE
                onQueryChanged(searchQuery)
            }

            override fun afterTextChanged(text: android.text.Editable?) = Unit
        })
        container.addView(search)
        container.addView(clear)
        return container
    }

    private fun setScreenContent(content: View) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            window.setDecorFitsSystemWindows(false)
            val left = content.paddingLeft
            val top = content.paddingTop
            val right = content.paddingRight
            val bottom = content.paddingBottom
            content.setOnApplyWindowInsetsListener { view, insets ->
                val systemBars = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout())
                } else {
                    null
                }
                view.setPadding(
                    left + (systemBars?.left ?: insets.systemWindowInsetLeft),
                    top + (systemBars?.top ?: insets.systemWindowInsetTop),
                    right + (systemBars?.right ?: insets.systemWindowInsetRight),
                    bottom + (systemBars?.bottom ?: insets.systemWindowInsetBottom),
                )
                insets
            }
        }
        setContentView(content)
    }

    private fun scroll(content: View): ScrollView =
        ScrollView(this).apply {
            addView(content)
            clipToPadding = false
        }

    private fun label(
        text: String,
        size: Float,
        color: Int = COLOR_TEXT,
        medium: Boolean = false,
    ): TextView =
        TextView(this).apply {
            this.text = text
            textSize = size
            setTextColor(color)
            if (medium) typeface = Typeface.create("sans-serif-medium", Typeface.NORMAL)
            setPadding(0, dp(4), 0, dp(4))
        }

    private fun selectableText(text: String): TextView =
        TextView(this).apply {
            this.text = text
            setTextIsSelectable(true)
            setPadding(dp(12), dp(12), dp(12), dp(12))
        }

    private fun input(hint: String, password: Boolean = false): EditText =
        EditText(this).apply {
            this.hint = hint
            inputType = if (password) {
                InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            } else {
                InputType.TYPE_CLASS_TEXT
            }
            textSize = 16f
            setTextColor(COLOR_TEXT)
            setHintTextColor(COLOR_SECONDARY_TEXT)
            background = roundedBackground(Color.WHITE, COLOR_INPUT_BORDER, 12)
            setPadding(dp(14), dp(12), dp(14), dp(12))
            minHeight = dp(48)
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { bottomMargin = dp(10) }
        }

    private fun button(
        text: String,
        primary: Boolean = false,
        action: () -> Unit,
    ): Button =
        Button(this).apply {
            this.text = text
            isAllCaps = false
            textSize = 15f
            typeface = Typeface.create("sans-serif-medium", Typeface.NORMAL)
            setTextColor(if (primary) Color.WHITE else COLOR_TEXT)
            background = roundedBackground(
                if (primary) COLOR_ACCENT else Color.WHITE,
                if (primary) null else COLOR_CARD_BORDER,
                14,
            )
            backgroundTintList = null
            elevation = 0f
            stateListAnimator = null
            minHeight = dp(48)
            setPadding(dp(12), dp(8), dp(12), dp(8))
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { bottomMargin = dp(8) }
            setOnClickListener { action() }
        }

    private fun roundedBackground(fillColor: Int, strokeColor: Int?, radiusDp: Int): GradientDrawable =
        GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            setColor(fillColor)
            cornerRadius = dp(radiusDp).toFloat()
            strokeColor?.let { setStroke(dp(1), it) }
        }

    private fun dp(value: Int): Int = (value * resources.displayMetrics.density).toInt()

    private companion object {
        const val REQUEST_IMPORT = 1001
        const val REQUEST_EXPORT = 1002
        const val MENU_IMPORT = 101
        const val MENU_EXPORT = 102
        const val MENU_MFA = 103
        const val MENU_LOCK = 104
        const val MENU_EDIT_CREDENTIAL = 201
        const val MENU_DELETE_CREDENTIAL = 202
        const val CLIPBOARD_CLEAR_DELAY_MS = 30_000L
        val COLOR_BACKGROUND = Color.rgb(244, 244, 248)
        val COLOR_TEXT = Color.rgb(29, 29, 31)
        val COLOR_SECONDARY_TEXT = Color.rgb(110, 110, 115)
        val COLOR_ACCENT = Color.rgb(0, 122, 255)
        val COLOR_CARD_BORDER = Color.rgb(230, 230, 235)
        val COLOR_INPUT_BORDER = Color.rgb(210, 210, 215)
        val COLOR_LOGO_BACKGROUND = Color.rgb(19, 21, 20)
        val BADGE_COLORS = arrayOf(
            Color.rgb(229, 239, 255) to Color.rgb(34, 89, 160),
            Color.rgb(232, 246, 237) to Color.rgb(45, 111, 69),
            Color.rgb(255, 240, 225) to Color.rgb(150, 91, 32),
            Color.rgb(244, 235, 255) to Color.rgb(105, 69, 150),
            Color.rgb(255, 235, 238) to Color.rgb(160, 66, 78),
            Color.rgb(232, 242, 244) to Color.rgb(48, 101, 111),
        )
    }
}
