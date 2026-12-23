package de.cwrau.gatekeeper

import android.app.Activity
import android.graphics.Typeface
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.os.Bundle
import android.os.CancellationSignal
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.view.ViewGroup
import android.view.WindowInsets
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import de.cwrau.gatekeeper.api.Approvals
import de.cwrau.gatekeeper.api.LoginItem
import de.cwrau.gatekeeper.api.Logins
import de.cwrau.gatekeeper.sign.Visible
import java.util.concurrent.Executors

class LoginsActivity : Activity() {
    private lateinit var prefs: Prefs
    private lateinit var content: LinearLayout
    private lateinit var status: TextView
    private lateinit var scroll: ScrollView
    private val worker = Executors.newSingleThreadExecutor()
    private var logins: List<LoginItem>? = null
    private val expanded = HashSet<String>()
    private var busy = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        prefs = Prefs(this)
        scroll = ScrollView(this)
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            val pad = dp(16)
            setPadding(pad, pad, pad, pad)
        }
        scroll.addView(root)
        scroll.setOnApplyWindowInsetsListener { v, insets ->
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                val b = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout())
                v.setPadding(b.left, b.top, b.right, b.bottom)
            }
            insets
        }
        root.addView(text(getString(R.string.logins_title), bold = true).apply { textSize = 22f })
        status = text(getString(R.string.loading))
        root.addView(status)
        root.addView(text(getString(R.string.logins_hint)))
        content = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        root.addView(content)
        setContentView(scroll)
    }

    override fun onResume() {
        super.onResume()
        load()
    }

    override fun onDestroy() {
        worker.shutdownNow()
        super.onDestroy()
    }

    private fun dp(v: Int): Int = (v * resources.displayMetrics.density).toInt()

    private fun text(s: String, bold: Boolean = false): TextView = TextView(this).apply {
        text = s
        setPadding(0, dp(4), 0, dp(4))
        if (bold) setTypeface(typeface, Typeface.BOLD)
    }

    private fun button(label: String, onClick: () -> Unit): Button = Button(this).apply {
        text = label
        isAllCaps = false
        isEnabled = !busy
        setOnClickListener { onClick() }
        layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
    }

    private fun load() {
        worker.execute {
            try {
                val client = prefs.client() ?: throw IllegalStateException(getString(R.string.not_enrolled))
                val list = client.logins()
                runOnUiThread {
                    if (logins == null) status.text = ""
                    logins = list
                    render()
                }
            } catch (e: Exception) {
                val msg = getString(R.string.logins_list_error, e.message ?: e.javaClass.simpleName)
                runOnUiThread { status.text = msg }
            }
        }
    }

    private fun render() {
        content.removeAllViews()
        val list = logins ?: return
        if (list.isEmpty()) content.addView(text(getString(R.string.logins_none)))
        for (l in list) renderLogin(l)
    }

    private fun renderLogin(l: LoginItem) {
        val all = l.id in expanded
        val max = if (all) Int.MAX_VALUE else SHOWN
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, dp(12), 0, dp(12))
        }
        fun line(s: String) = Visible.text(s, keepNewlines = false)
        box.addView(text(line(l.name), bold = true))
        box.addView(text(getString(R.string.logins_server, line(l.server), line(l.loginServer))))
        box.addView(text(getString(R.string.logins_granted, l.granted.size, line(Logins.shorten(l.granted, max)))))
        box.addView(text(getString(R.string.logins_requested, l.requested.size, line(Logins.shorten(l.requested, max)))))
        if (!all && maxOf(l.granted.size, l.requested.size) > SHOWN) {
            box.addView(button(getString(R.string.logins_all)) {
                expanded.add(l.id)
                render()
            })
        }
        val expiry = when {
            l.expiresAt.isEmpty() -> getString(R.string.logins_no_expiry)
            l.refreshable -> getString(R.string.logins_expires_renewed, line(l.expiresAt))
            else -> getString(R.string.logins_expires, line(l.expiresAt))
        }
        box.addView(text(expiry))
        box.addView(button(getString(R.string.logins_again)) { confirm(l) })
        content.addView(box)
    }

    private fun confirm(l: LoginItem) {
        if (busy) return
        val sig = try {
            ConfirmKey.signature()
        } catch (_: KeyPermanentlyInvalidatedException) {
            null
        }
        val pub = ConfirmKey.publicKeyDer()
        if (sig == null || pub == null || Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
            done(getString(R.string.logins_needs_confirm_key))
            return
        }
        busy = true
        status.text = getString(R.string.confirming)
        render()
        Screens.toStatus(scroll)
        val prompt = BiometricPrompt.Builder(this)
            .setTitle(getString(R.string.logins_confirm, Visible.text(l.name, keepNewlines = false)))
            .setSubtitle(Visible.text(l.server, keepNewlines = false))
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG or BiometricManager.Authenticators.DEVICE_CREDENTIAL)
            .build()
        prompt.authenticate(BiometricPrompt.CryptoObject(sig), CancellationSignal(), mainExecutor, object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                val s = result.cryptoObject?.signature
                if (s == null) done(getString(R.string.logins_error, "no confirmation")) else start(l, AuthorizedSigner(s, pub))
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                done(getString(R.string.approval_not_confirmed, errString))
            }
        })
    }

    private fun start(l: LoginItem, by: AuthorizedSigner) {
        status.text = getString(R.string.logins_starting)
        worker.execute {
            try {
                val client = prefs.client()
                val origin = prefs.origin
                if (client == null || origin == null) throw IllegalStateException(getString(R.string.not_enrolled))
                val url = Approvals.actionUrl(origin, client.loginAgain(l.id, by))
                runOnUiThread { done(Screens.openPage(this, url) ?: getString(R.string.logins_opened)) }
            } catch (e: Exception) {
                val msg = getString(R.string.logins_error, e.message ?: e.javaClass.simpleName)
                runOnUiThread { done(msg) }
            }
        }
    }

    private fun done(msg: String) {
        busy = false
        status.text = msg
        render()
        Screens.toStatus(scroll)
    }

    companion object {
        private const val SHOWN = 8
    }
}
