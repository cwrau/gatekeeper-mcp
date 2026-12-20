package de.cwrau.gatekeeper

import android.app.Activity
import android.graphics.Typeface
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.os.Bundle
import android.os.CancellationSignal
import android.os.Handler
import android.os.Looper
import android.security.keystore.KeyPermanentlyInvalidatedException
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
import de.cwrau.gatekeeper.api.PinUnlock
import de.cwrau.gatekeeper.api.PinView
import de.cwrau.gatekeeper.sign.Pin
import de.cwrau.gatekeeper.sign.Visible
import java.net.URI
import java.time.Duration
import java.time.Instant
import java.time.OffsetDateTime
import java.util.concurrent.Executors

class PinActivity : Activity() {
    private lateinit var prefs: Prefs
    private lateinit var content: LinearLayout
    private lateinit var status: TextView
    private val worker = Executors.newSingleThreadExecutor()
    private val ticker = Handler(Looper.getMainLooper())
    private var id: String? = null
    private var view: PinView? = null
    private var pinKey: ByteArray? = null
    private var blocked: String? = null
    private var pinField: EditText? = null
    private var running = false
    private var finished = false
    @Volatile private var alive = true

    private var countdown: TextView? = null
    private var shownExpired = false

    private val tick = object : Runnable {
        override fun run() {
            if (!alive || finished) return
            val v = view
            if (v != null) {
                val expired = isExpired(v)
                if (expired != shownExpired && !running) render() else countdown?.text = remaining(v)
            }
            ticker.postDelayed(this, 1000)
        }
    }

    private fun isExpired(v: PinView): Boolean = left(v.expiresAt)?.isNegative ?: true

    private fun remaining(v: PinView): String {
        val d = left(v.expiresAt)
        return if (d == null || d.isNegative) getString(R.string.expired) else getString(R.string.minutes_left, d.toMinutes(), d.seconds % 60)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        prefs = Prefs(this)
        val scroll = ScrollView(this)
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
            text = getString(R.string.pin_title)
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
        ticker.postDelayed(tick, 1000)
    }

    override fun onDestroy() {
        alive = false
        ticker.removeCallbacks(tick)
        pinField?.text?.clear()
        worker.shutdownNow()
        super.onDestroy()
    }

    private fun dp(v: Int): Int = (v * resources.displayMetrics.density).toInt()

    private fun text(s: String, bold: Boolean = false, mono: Boolean = false): TextView = TextView(this).apply {
        text = s
        setPadding(0, dp(4), 0, dp(4))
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
        val reqId = id ?: return
        worker.execute {
            val msg: String? = try {
                val client = prefs.client() ?: throw IllegalStateException(getString(R.string.not_enrolled))
                val key = client.queue().pinKey
                val v = client.pinRequest(reqId)
                val problem = when {
                    v.state != PinUnlock.STATE_WAITING -> getString(R.string.pin_not_waiting, v.state)
                    key == null -> getString(R.string.pin_no_key)
                    v.triesLeft < Pin.MIN_TRIES -> getString(R.string.pin_too_few_tries, v.triesLeft)
                    !ConfirmKey.supported || ConfirmKey.publicKeyDer() == null -> getString(R.string.pin_needs_confirm_key)
                    else -> v.problem()
                }
                runOnUiThread {
                    view = v
                    pinKey = key
                    blocked = problem
                    render()
                }
                null
            } catch (e: ApiException) {
                if (e.status == 404) getString(R.string.pin_gone) else getString(R.string.pin_error, e.message ?: "")
            } catch (e: Exception) {
                getString(R.string.pin_error, e.message ?: e.javaClass.simpleName)
            }
            if (msg != null) runOnUiThread { status.text = msg }
        }
    }

    private fun left(expiresAt: String): Duration? = try {
        Duration.between(Instant.now(), OffsetDateTime.parse(expiresAt).toInstant())
    } catch (_: java.time.format.DateTimeParseException) {
        null
    }

    private fun render() {
        content.removeAllViews()
        val v = view
        if (v == null) {
            if (status.text.isNullOrEmpty()) status.text = getString(R.string.loading)
            return
        }
        val origin = prefs.origin?.let { runCatching { URI(it).host }.getOrNull() }.orEmpty()
        val ssh = v.ssh
        if (ssh == null) {
            content.addView(text(getString(R.string.pin_where, origin, Visible.text(v.host, keepNewlines = false), Visible.text(v.repo, keepNewlines = false), Visible.text(v.session, keepNewlines = false))))
        } else {
            val host = if (ssh.host.isEmpty()) getString(R.string.pin_ssh_unknown_host) else Visible.text(ssh.host, keepNewlines = false)
            content.addView(text(getString(R.string.pin_ssh_where, origin, Visible.text(ssh.user, keepNewlines = false), host, Visible.text(ssh.caller, keepNewlines = false)), bold = true))
            content.addView(text(getString(R.string.pin_ssh_host_key, if (ssh.hostKey.isEmpty()) "-" else Visible.text(ssh.hostKey, keepNewlines = false)), mono = true))
        }
        content.addView(text(getString(R.string.pin_card, v.serial, v.fingerprint, v.triesLeft), mono = true))
        val expired = isExpired(v)
        shownExpired = expired
        countdown = null
        if (!finished) {
            content.addView(text(remaining(v), bold = true).also { countdown = it })
        }
        content.addView(text(getString(if (ssh == null) R.string.pin_warning else R.string.pin_ssh_warning), bold = true))
        if (ssh == null) content.addView(text(resources.getQuantityString(R.plurals.sign_count, v.entries.size, v.entries.size), bold = true))
        for ((i, e) in v.entries.withIndex()) content.addView(EntryViews.entry(this, v.start + i, e))
        blocked?.let { content.addView(text(it, bold = true)) }
        if (finished) {
            content.addView(button(getString(R.string.close), true) { finish() })
            return
        }
        val field = pinField ?: EditText(this).apply {
            hint = getString(R.string.card_pin)
            contentDescription = getString(R.string.card_pin)
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
            isSingleLine = true
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
        }.also { pinField = it }
        (field.parent as? ViewGroup)?.removeView(field)
        field.isEnabled = !running
        content.addView(field)
        content.addView(button(getString(R.string.pin_send), blocked == null && !running && !expired) {
            val chars = Pin.chars(field.text)
            field.text.clear()
            if (chars.isEmpty()) {
                status.text = getString(R.string.card_pin_empty)
            } else {
                confirmAndSend(v, chars)
            }
        })
        content.addView(button(getString(R.string.sign_refuse), !running) { refuse(v) })
    }

    private fun confirmAndSend(v: PinView, chars: CharArray) {
        val padded = try {
            PinUnlock.pad(chars)
        } catch (e: IllegalArgumentException) {
            status.text = getString(R.string.pin_error, e.message ?: "")
            return
        } finally {
            chars.fill('\u0000')
        }
        val sig = try {
            ConfirmKey.signature()
        } catch (_: KeyPermanentlyInvalidatedException) {
            null
        }
        val pub = ConfirmKey.publicKeyDer()
        if (sig == null || pub == null || Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
            padded.fill(0)
            status.text = getString(R.string.pin_needs_confirm_key)
            return
        }
        running = true
        render()
        val prompt = BiometricPrompt.Builder(this)
            .setTitle(getString(R.string.pin_confirm_title))
            .setSubtitle(getString(R.string.pin_confirm_subtitle, v.serial))
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG or BiometricManager.Authenticators.DEVICE_CREDENTIAL)
            .build()
        prompt.authenticate(BiometricPrompt.CryptoObject(sig), CancellationSignal(), mainExecutor, object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                val s = result.cryptoObject?.signature
                if (s == null) {
                    padded.fill(0)
                    done(getString(R.string.pin_error, "no confirmation"), false)
                    return
                }
                send(v, padded, AuthorizedSigner(s, pub))
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                padded.fill(0)
                done(getString(R.string.pin_not_confirmed, errString), false)
            }
        })
    }

    private fun send(v: PinView, padded: ByteArray, by: AuthorizedSigner) {
        val client = prefs.client()
        val key = pinKey
        val device = prefs.name
        if (client == null || key == null || device == null) {
            padded.fill(0)
            done(getString(R.string.not_enrolled), false)
            return
        }
        status.text = getString(R.string.pin_sending)
        worker.execute {
            val (msg, end) = try {
                val sealed = try {
                    PinUnlock.seal(key, padded, PinUnlock.info(v, device))
                } finally {
                    padded.fill(0)
                }
                client.answerPin(v.id, sealed, by)
                runOnUiThread { status.text = getString(R.string.pin_delivered) }
                outcome(client, v.id)
            } catch (e: ApiException) {
                when (e.status) {
                    404 -> getString(R.string.pin_gone) to true
                    409 -> getString(R.string.pin_answered_elsewhere) to true
                    422 -> getString(R.string.pin_seal_refused) to true
                    else -> getString(R.string.pin_error, e.message ?: "") to false
                }
            } catch (e: Exception) {
                getString(R.string.pin_error, e.message ?: e.javaClass.simpleName) to false
            }
            runOnUiThread { done(msg, end) }
        }
    }

    private fun outcome(client: de.cwrau.gatekeeper.api.Client, reqId: String): Pair<String, Boolean> {
        val until = System.currentTimeMillis() + RESULT_WAIT_MS
        while (alive && System.currentTimeMillis() < until) {
            val v = try {
                client.pinRequest(reqId)
            } catch (e: ApiException) {
                if (e.status == 404) return getString(R.string.pin_result_unknown) to true
                throw e
            }
            when (v.state) {
                PinUnlock.STATE_UNLOCKED -> return getString(R.string.pin_unlocked) to true
                PinUnlock.STATE_WRONG_PIN -> return (v.triesAfter?.let { getString(R.string.pin_wrong, it) } ?: getString(R.string.pin_wrong_unknown)) to true
                PinUnlock.STATE_DELIVERED -> Thread.sleep(POLL_MS)
                else -> return getString(R.string.pin_failed, v.state) to true
            }
        }
        return getString(R.string.pin_result_unknown) to true
    }

    private fun refuse(v: PinView) {
        val client = prefs.client() ?: return
        running = true
        render()
        worker.execute {
            val msg = try {
                client.refusePin(v.id, "refused on the phone")
                getString(if (v.ssh == null) R.string.pin_refused else R.string.pin_ssh_refused)
            } catch (e: Exception) {
                getString(R.string.pin_error, e.message ?: e.javaClass.simpleName)
            }
            runOnUiThread { done(msg, true) }
        }
    }

    private fun done(msg: String, end: Boolean) {
        running = false
        finished = end
        status.text = msg
        if (end) id?.let { Notifications.cancelLogin(this, it) }
        render()
    }

    companion object {
        const val EXTRA_ID = "pin_id"
        private const val RESULT_WAIT_MS = 90_000L
        private const val POLL_MS = 2_000L
    }
}
