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
import android.view.WindowManager
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import de.cwrau.gatekeeper.api.RuleItem
import de.cwrau.gatekeeper.sign.Visible
import java.util.concurrent.Executors

class RulesActivity : Activity() {
    private lateinit var prefs: Prefs
    private lateinit var content: LinearLayout
    private lateinit var status: TextView
    private lateinit var scroll: ScrollView
    private val worker = Executors.newSingleThreadExecutor()
    private var rules: List<RuleItem>? = null
    private var busy = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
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
        root.addView(text(getString(R.string.rules_title), bold = true).apply { textSize = 22f })
        status = text(getString(R.string.loading))
        root.addView(status)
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

    private fun load() {
        worker.execute {
            try {
                val client = prefs.client() ?: throw IllegalStateException(getString(R.string.not_enrolled))
                val list = client.rules()
                runOnUiThread {
                    if (rules == null) status.text = ""
                    rules = list
                    render()
                }
            } catch (e: Exception) {
                val msg = getString(R.string.rules_list_error, e.message ?: e.javaClass.simpleName)
                runOnUiThread { status.text = msg }
            }
        }
    }

    private fun render() {
        content.removeAllViews()
        val list = rules ?: return
        if (list.isEmpty()) content.addView(text(getString(R.string.rules_none)))
        for (r in list) renderRule(r)
    }

    private fun renderRule(r: RuleItem) {
        fun line(s: String) = Visible.text(s, keepNewlines = false)
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, dp(12), 0, dp(12))
        }
        val sentence = line(r.text)
        box.addView(text(if (r.broad) getString(R.string.remember_broad, sentence) else sentence, bold = r.broad))
        val ends = if (r.expiresAt.isEmpty()) "" else getString(R.string.rules_ends, line(r.expiresAt))
        box.addView(text(getString(R.string.rules_meta, line(r.createdAt), r.uses) + ends))
        if (r.inactive.isNotEmpty()) box.addView(text(getString(R.string.rules_inactive, line(r.inactive))))
        box.addView(Button(this).apply {
            text = getString(R.string.rules_delete)
            isAllCaps = false
            isEnabled = !busy
            setOnClickListener { confirm(r) }
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
        })
        content.addView(box)
    }

    private fun confirm(r: RuleItem) {
        if (busy) return
        val sig = try {
            ConfirmKey.signature()
        } catch (_: KeyPermanentlyInvalidatedException) {
            null
        }
        val pub = ConfirmKey.publicKeyDer()
        if (sig == null || pub == null || Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
            done(getString(R.string.rules_needs_confirm_key))
            return
        }
        busy = true
        status.text = getString(R.string.confirming)
        render()
        Screens.toStatus(scroll)
        val prompt = BiometricPrompt.Builder(this)
            .setTitle(getString(R.string.rules_confirm_delete))
            .setSubtitle(Visible.text(r.text, keepNewlines = false))
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG or BiometricManager.Authenticators.DEVICE_CREDENTIAL)
            .build()
        prompt.authenticate(BiometricPrompt.CryptoObject(sig), CancellationSignal(), mainExecutor, object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                val s = result.cryptoObject?.signature
                if (s == null) done(getString(R.string.rules_delete_error, "no confirmation")) else delete(r, AuthorizedSigner(s, pub))
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                done(getString(R.string.approval_not_confirmed, errString))
            }
        })
    }

    private fun delete(r: RuleItem, by: AuthorizedSigner) {
        worker.execute {
            val msg = try {
                val client = prefs.client() ?: throw IllegalStateException(getString(R.string.not_enrolled))
                client.deleteRule(r.id, by)
                getString(R.string.rules_deleted)
            } catch (e: Exception) {
                getString(R.string.rules_delete_error, e.message ?: e.javaClass.simpleName)
            }
            runOnUiThread {
                done(msg)
                load()
            }
        }
    }

    private fun done(msg: String) {
        busy = false
        status.text = msg
        render()
        Screens.toStatus(scroll)
    }
}
