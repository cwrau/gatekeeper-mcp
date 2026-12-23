package de.cwrau.gatekeeper

import android.app.Activity
import android.graphics.Typeface
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.os.Bundle
import android.os.CancellationSignal
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.text.InputFilter
import android.text.InputType
import android.view.View
import android.view.ViewGroup
import android.view.WindowInsets
import android.view.WindowManager
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import de.cwrau.gatekeeper.api.ApiException
import de.cwrau.gatekeeper.api.ApprovalItem
import de.cwrau.gatekeeper.api.Choice
import de.cwrau.gatekeeper.api.Offer
import de.cwrau.gatekeeper.sign.Visible
import java.util.concurrent.Executors

class ApprovalActivity : Activity() {
    private lateinit var prefs: Prefs
    private lateinit var content: LinearLayout
    private lateinit var status: TextView
    private val worker = Executors.newSingleThreadExecutor()
    private var id: String? = null
    private var item: ApprovalItem? = null
    private var reason: EditText? = null
    private var panel: RememberPanel? = null
    private lateinit var scroll: ScrollView
    private val step = Step()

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
                val b = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout() or WindowInsets.Type.ime())
                v.setPadding(b.left, b.top, b.right, b.bottom)
            }
            insets
        }
        root.addView(TextView(this).apply {
            text = getString(R.string.approval_title)
            textSize = 22f
            setTypeface(typeface, Typeface.BOLD)
        })
        status = TextView(this).apply { setPadding(0, dp(8), 0, dp(8)) }
        root.addView(status)
        content = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        root.addView(content)
        setContentView(scroll)
        id = intent.getStringExtra(EXTRA_ID)
        load()
        render()
    }

    override fun onDestroy() {
        worker.shutdownNow()
        super.onDestroy()
    }

    private fun dp(v: Int): Int = (v * resources.displayMetrics.density).toInt()

    private fun text(s: String, bold: Boolean = false, mono: Boolean = false): TextView = TextView(this).apply {
        text = s
        setPadding(0, dp(4), 0, dp(4))
        setTextIsSelectable(true)
        if (bold) setTypeface(typeface, Typeface.BOLD)
        if (mono) typeface = Typeface.MONOSPACE
    }

    private fun button(label: String, enabled: Boolean, onClick: () -> Unit): Button = Button(this).apply {
        text = label
        isAllCaps = false
        isEnabled = enabled
        setOnClickListener { onClick() }
        layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
    }

    private fun load() {
        val want = id ?: return
        worker.execute {
            val msg: String? = try {
                val client = prefs.client() ?: throw IllegalStateException(getString(R.string.not_enrolled))
                val found = client.queue().approvals.firstOrNull { it.id == want }
                if (found == null) {
                    getString(R.string.approval_gone)
                } else {
                    runOnUiThread {
                        item = found
                        render()
                    }
                    null
                }
            } catch (e: Exception) {
                getString(R.string.approval_error, e.message ?: e.javaClass.simpleName)
            }
            if (msg != null) runOnUiThread { status.text = msg }
        }
    }

    private fun render() {
        content.removeAllViews()
        val a = item
        if (a == null) {
            if (status.text.isNullOrEmpty()) status.text = getString(R.string.loading)
            return
        }
        content.addView(text(Visible.text(a.tool, keepNewlines = false), bold = true))
        content.addView(text(getString(R.string.approval_id, a.id)))
        val aoe = a.aoe
        if (aoe != null) {
            content.addView(SessionLink.view(this, aoe))
        } else {
            val label = if (a.sessionLabel.isEmpty()) "" else " (" + Visible.text(a.sessionLabel, keepNewlines = false) + ")"
            content.addView(text(getString(R.string.approval_session, Visible.text(a.session, keepNewlines = false) + label)))
        }
        if (!step.details) return
        val rule = if (a.rule.isEmpty()) "" else getString(R.string.approval_rule, Visible.text(a.rule, keepNewlines = false))
        content.addView(text(getString(R.string.approval_tier, a.tier) + rule))
        content.addView(text(getString(R.string.approval_times, a.requestedAt, a.expiresAt)))
        for (f in a.facts) {
            val runes = f.value.codePointCount(0, f.value.length)
            content.addView(text(getString(R.string.approval_fact, Visible.text(f.key, keepNewlines = false), runes), bold = true))
            content.addView(text(Visible.text(f.value), mono = true))
        }
        if (step.close) {
            content.addView(button(getString(R.string.close), true) { finish() })
            return
        }
        val field = reason ?: EditText(this).apply {
            hint = getString(R.string.approval_reason)
            contentDescription = getString(R.string.approval_reason)
            inputType = InputType.TYPE_CLASS_TEXT
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
            filters = arrayOf(InputFilter.LengthFilter(MAX_REASON))
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
        }.also { reason = it }
        (field.parent as? ViewGroup)?.removeView(field)
        content.addView(button(getString(R.string.approve), true) { confirm(a, true) })
        content.addView(field)
        content.addView(button(getString(R.string.deny), true) { confirm(a, false) })
        renderRemember(a)
    }

    private fun renderRemember(a: ApprovalItem) {
        val offer = a.remember ?: return
        val open = panel
        if (open == null) {
            content.addView(button(getString(R.string.remember_open), true) {
                panel = newPanel(a, offer)
                render()
            })
            return
        }
        (open.view.parent as? ViewGroup)?.removeView(open.view)
        content.addView(open.view)
    }

    private fun newPanel(a: ApprovalItem, offer: Offer): RememberPanel = RememberPanel(
        this,
        offer,
        { reason?.text?.toString().orEmpty() },
        { preview(a, it) },
        { confirm(a, it.approve, it) },
    )

    private fun preview(a: ApprovalItem, choice: Choice) {
        status.text = getString(R.string.remember_loading)
        worker.execute {
            try {
                val client = prefs.client() ?: throw IllegalStateException(getString(R.string.not_enrolled))
                val found = client.preview(a, choice)
                runOnUiThread {
                    status.text = ""
                    panel?.show(choice, found)
                }
            } catch (e: Exception) {
                val msg = getString(R.string.approval_error, e.message ?: e.javaClass.simpleName)
                runOnUiThread { status.text = msg }
            }
        }
    }

    private fun confirm(a: ApprovalItem, approve: Boolean, remember: Choice? = null) {
        if (!step.form) return
        val sig = try {
            ConfirmKey.signature()
        } catch (_: KeyPermanentlyInvalidatedException) {
            null
        }
        val pub = ConfirmKey.publicKeyDer()
        if (sig == null || pub == null || Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
            status.text = getString(R.string.approval_needs_confirm_key)
            return
        }
        val why = if (approve) "" else remember?.reason ?: reason?.text?.toString().orEmpty()
        step.begin()
        status.text = getString(R.string.confirming)
        render()
        Screens.toStatus(scroll)
        val prompt = BiometricPrompt.Builder(this)
            .setTitle(getString(if (approve) R.string.approval_confirm_approve else R.string.approval_confirm_deny))
            .setSubtitle(Visible.text(a.tool, keepNewlines = false))
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG or BiometricManager.Authenticators.DEVICE_CREDENTIAL)
            .build()
        prompt.authenticate(BiometricPrompt.CryptoObject(sig), CancellationSignal(), mainExecutor, object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                val s = result.cryptoObject?.signature
                if (s == null) {
                    done(getString(R.string.approval_error, "no confirmation"), false)
                    return
                }
                decide(a, approve, why, AuthorizedSigner(s, pub), remember)
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                done(getString(R.string.approval_not_confirmed, errString), false)
            }
        })
    }

    private fun decide(a: ApprovalItem, approve: Boolean, why: String, by: AuthorizedSigner, remember: Choice?) {
        val client = prefs.client()
        if (client == null) {
            done(getString(R.string.not_enrolled), false)
            return
        }
        status.text = getString(R.string.sending_decision)
        worker.execute {
            val (msg, end) = try {
                val st = client.decide(a, approve, why, by, remember)
                getString(if (st == "approved") R.string.approval_approved else R.string.approval_denied) to true
            } catch (e: ApiException) {
                when (e.status) {
                    404 -> getString(R.string.approval_gone) to true
                    409 -> getString(R.string.approval_changed) to true
                    else -> getString(R.string.approval_error, e.message ?: "") to false
                }
            } catch (e: Exception) {
                getString(R.string.approval_error, e.message ?: e.javaClass.simpleName) to false
            }
            runOnUiThread { done(msg, end) }
        }
    }

    private fun done(msg: String, end: Boolean) {
        step.finish(end)
        status.text = msg
        if (end) item?.id?.let { Notifications.cancelLogin(this, it) }
        render()
        Screens.toStatus(scroll)
    }

    companion object {
        const val EXTRA_ID = "approval_id"
        private const val MAX_REASON = 200
    }
}
