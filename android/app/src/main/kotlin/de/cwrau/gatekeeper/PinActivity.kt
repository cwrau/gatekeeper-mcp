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
import android.view.ViewGroup
import android.view.WindowInsets
import android.view.WindowManager
import android.widget.Button
import android.widget.CheckBox
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import de.cwrau.gatekeeper.api.ApiException
import de.cwrau.gatekeeper.api.PinUnlock
import de.cwrau.gatekeeper.api.PinView
import de.cwrau.gatekeeper.sign.CardSerial
import de.cwrau.gatekeeper.sign.Pin
import de.cwrau.gatekeeper.sign.PinUnusableException
import de.cwrau.gatekeeper.sign.PinUse
import de.cwrau.gatekeeper.sign.StoredPin
import de.cwrau.gatekeeper.sign.Visible
import java.io.IOException
import java.net.ConnectException
import java.net.URI
import java.net.UnknownHostException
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
    private var pinField: PinField? = null
    private var remember = false
    private lateinit var scroll: ScrollView
    private val step = Step()
    @Volatile private var alive = true

    private var countdown: TextView? = null
    private var shownExpired = false

    private val tick = object : Runnable {
        override fun run() {
            if (!alive || step.done) return
            val v = view
            if (v != null && step.form) {
                if (isExpired(v) != shownExpired) render() else countdown?.text = remaining(v)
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
        pinField?.wipe()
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
        val typing = pinField?.hasFocus() == true
        content.removeAllViews()
        val v = view
        if (v == null) {
            if (status.text.isNullOrEmpty()) status.text = getString(R.string.loading)
            return
        }
        val origin = prefs.origin?.let { runCatching { URI(it).host }.getOrNull() }.orEmpty()
        val ssh = v.ssh
        val terminal = v.terminal
        if (terminal != null) {
            content.addView(text(getString(R.string.pin_terminal_where, origin, Visible.text(terminal.program, keepNewlines = false), Visible.text(terminal.directory, keepNewlines = false), Visible.text(terminal.caller, keepNewlines = false)), bold = true))
            content.addView(text(Visible.text(terminal.command, keepNewlines = false), mono = true))
        } else if (ssh == null) {
            val host = Visible.text(v.host, keepNewlines = false)
            val repo = Visible.text(v.repo, keepNewlines = false)
            content.addView(text(if (v.aoe != null) getString(R.string.pin_where_aoe, origin, host, repo) else getString(R.string.pin_where, origin, host, repo, Visible.text(v.session, keepNewlines = false))))
        } else {
            val host = if (ssh.host.isEmpty()) getString(R.string.pin_ssh_unknown_host) else Visible.text(ssh.host, keepNewlines = false)
            val user = Visible.text(ssh.user, keepNewlines = false)
            content.addView(text(if (v.aoe != null) getString(R.string.pin_ssh_where_aoe, origin, user, host) else getString(R.string.pin_ssh_where, origin, user, host, Visible.text(ssh.caller, keepNewlines = false)), bold = true))
        }
        v.aoe?.let { content.addView(SessionLink.view(this, it)) }
        if (!step.details) {
            countdown = null
            if (step.close) content.addView(button(getString(R.string.close), true) { finish() })
            return
        }
        if (ssh != null) {
            content.addView(text(getString(R.string.pin_ssh_host_key, if (ssh.hostKey.isEmpty()) "-" else Visible.text(ssh.hostKey, keepNewlines = false)), mono = true))
        }
        val details = if (terminal != null) getString(R.string.pin_terminal_card, v.serial, v.triesLeft) else getString(R.string.pin_card, v.serial, v.fingerprint, v.triesLeft)
        content.addView(text(details, mono = true))
        val expired = isExpired(v)
        shownExpired = expired
        countdown = null
        if (step.form) {
            content.addView(text(remaining(v), bold = true).also { countdown = it })
        }
        val warning = when {
            terminal != null -> R.string.pin_terminal_warning
            ssh != null -> R.string.pin_ssh_warning
            else -> R.string.pin_warning
        }
        content.addView(text(getString(warning), bold = true))
        if (ssh == null && terminal == null) content.addView(text(EntryViews.countText(this, v.entries), bold = true))
        for ((i, e) in v.entries.withIndex()) content.addView(EntryViews.entry(this, v.start + i, e))
        blocked?.let { content.addView(text(it, bold = true)) }
        if (step.close) {
            content.addView(button(getString(R.string.close), true) { finish() })
            return
        }
        val ready = blocked == null && !expired
        val card = card(v)
        content.addView(text(if (terminal != null) getString(R.string.card_pin_for_terminal, card) else getString(R.string.card_pin_for, card, v.fingerprint), bold = true))
        val serial = CardSerial.of(v.serial)
        if (serial != null && SavedPins.vault(this).usable(serial)) {
            content.addView(button(getString(R.string.saved_pin_use, card), ready) { useSaved(v, serial) })
            content.addView(button(getString(R.string.saved_pin_forget, card), true) {
                if (!step.form) return@button
                SavedPins.vault(this).forget(serial)
                status.text = getString(R.string.saved_pin_forgotten)
                render()
            })
        }
        val field = pinField ?: PinField(this).also { pinField = it }
        content.addView(field)
        if (typing) field.focusInput()
        if (serial != null && v.canRemember && SavedPins.supported(this)) {
            content.addView(CheckBox(this).apply {
                text = getString(R.string.saved_pin_remember, card)
                isChecked = remember
                setOnCheckedChangeListener { _, on -> remember = on }
            })
        }
        content.addView(button(getString(R.string.pin_send), ready) {
            if (!step.form) return@button
            val chars = field.take()
            if (chars.isEmpty()) {
                status.text = getString(R.string.card_pin_empty)
            } else {
                useTyped(v, chars, serial.takeIf { remember && v.canRemember })
            }
        })
        content.addView(button(getString(R.string.sign_refuse), true) { refuse(v) })
    }

    private fun card(v: PinView): String = SavedPins.card(this, v.cardName, v.serial)

    private class Secret(val padded: ByteArray, val card: String, val saved: Boolean, val keep: StoredPin?, val note: String?)

    private fun useTyped(v: PinView, chars: CharArray, keepFor: String?) {
        val padded = try {
            PinUnlock.pad(chars)
        } catch (e: IllegalArgumentException) {
            status.text = getString(R.string.pin_error, e.message ?: "")
            return
        } finally {
            chars.fill('\u0000')
        }
        begin(R.string.confirming)
        if (keepFor == null) {
            confirmAndSend(v, Secret(padded, v.serial, false, null, null))
            return
        }
        worker.execute {
            val secret = try {
                Secret(padded, keepFor, false, SavedPins.vault(this).seal(keepFor, padded, v.cardName), null)
            } catch (e: Exception) {
                Secret(padded, keepFor, false, null, getString(R.string.saved_pin_not_kept, e.message ?: e.javaClass.simpleName))
            }
            runOnUiThread { confirmAndSend(v, secret) }
        }
    }

    private fun useSaved(v: PinView, serial: String) {
        if (!step.form || Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return
        pinField?.wipe()
        val vault = SavedPins.vault(this)
        val cipher = try {
            vault.opener(serial)
        } catch (e: Exception) {
            status.text = getString(R.string.saved_pin_not_opened, e.message ?: e.javaClass.simpleName)
            return
        }
        if (cipher == null) {
            status.text = getString(R.string.saved_pin_lost)
            render()
            return
        }
        begin(R.string.saved_pin_waiting)
        SavedPins.release(this, card(v), cipher, opened = { c ->
            if (!alive) return@release
            worker.execute {
                try {
                    val padded = vault.open(serial, c)
                    runOnUiThread { confirmAndSend(v, Secret(padded, serial, true, null, null)) }
                } catch (_: PinUnusableException) {
                    runOnUiThread { done(getString(R.string.saved_pin_lost), false) }
                } catch (e: Exception) {
                    runOnUiThread { done(getString(R.string.saved_pin_not_opened, e.message ?: e.javaClass.simpleName), false) }
                }
            }
        }, stopped = { done(getString(R.string.saved_pin_not_opened, it), false) })
    }

    private fun confirmAndSend(v: PinView, secret: Secret) {
        val padded = secret.padded
        if (!alive) {
            padded.fill(0)
            return
        }
        val sig = try {
            ConfirmKey.signature()
        } catch (_: KeyPermanentlyInvalidatedException) {
            null
        }
        val pub = ConfirmKey.publicKeyDer()
        if (sig == null || pub == null || Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
            padded.fill(0)
            done(getString(R.string.pin_needs_confirm_key), false)
            return
        }
        val title = getString(R.string.pin_confirm_title)
        if (secret.saved) status.text = getString(R.string.saved_pin_confirming)
        val prompt = BiometricPrompt.Builder(this)
            .setTitle(if (secret.saved) getString(R.string.second_touch, title) else title)
            .setSubtitle(card(v))
            .setDescription(getString(R.string.pin_confirm_text))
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
                send(v, secret, AuthorizedSigner(s, pub))
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                padded.fill(0)
                done(getString(R.string.pin_not_confirmed, errString), false)
            }
        })
    }

    private fun send(v: PinView, secret: Secret, by: AuthorizedSigner) {
        val padded = secret.padded
        if (!alive) {
            padded.fill(0)
            return
        }
        val client = prefs.client()
        val key = pinKey
        val device = prefs.name
        if (client == null || key == null || device == null) {
            padded.fill(0)
            done(getString(R.string.not_enrolled), false)
            return
        }
        status.text = getString(R.string.pin_sending)
        deliveries.execute {
            var use = PinUse.UNKNOWN
            val (msg, end) = try {
                val sealed = try {
                    PinUnlock.seal(key, padded, PinUnlock.info(v, device))
                } finally {
                    padded.fill(0)
                }
                if (secret.saved) SavedPins.vault(this).using(secret.card)
                client.answerPin(v.id, sealed, by, verify = secret.keep != null && v.terminal != null)
                runOnUiThread { if (alive) delivered(v.id) else Notifications.cancelLogin(this, v.id) }
                outcome(client, v.id, v.triesLeft, secret)
            } catch (e: ApiException) {
                if (e.status == 404 || e.status == 422) use = PinUse.NOT_REFUSED
                when (e.status) {
                    404 -> getString(R.string.pin_gone) to true
                    409 -> getString(R.string.pin_answered_elsewhere) to true
                    422 -> getString(R.string.pin_seal_refused) to true
                    else -> getString(R.string.pin_error, e.message ?: "") to false
                }
            } catch (e: Exception) {
                if (e is ConnectException || e is UnknownHostException) use = PinUse.NOT_REFUSED
                getString(R.string.pin_error, e.message ?: e.javaClass.simpleName) to false
            }
            val shown = listOfNotNull(msg, if (secret.saved) SavedPins.finish(this, secret.card, use) else null).joinToString("\n")
            runOnUiThread { if (alive) done(shown, end) }
        }
    }

    private fun settle(v: PinView, triesBefore: Int, secret: Secret): String {
        val msg = when (v.state) {
            PinUnlock.STATE_UNLOCKED -> getString(if (v.pinUsed == false) R.string.pin_unlocked_unused else R.string.pin_unlocked)
            PinUnlock.STATE_WRONG_PIN -> v.triesAfter?.let { getString(R.string.pin_wrong, it) } ?: getString(R.string.pin_wrong_unknown)
            else -> getString(R.string.pin_failed, v.state)
        }
        val use = PinUse.of(v, triesBefore).let { if (it == PinUse.ACCEPTED && !secret.saved && !v.mayKeep) PinUse.UNKNOWN else it }
        val note = SavedPins.settle(this, secret.card, use, secret.saved, secret.keep) ?: secret.note
        return listOfNotNull(msg, note).joinToString("\n")
    }

    private fun outcome(client: de.cwrau.gatekeeper.api.Client, reqId: String, triesBefore: Int, secret: Secret): Pair<String, Boolean> {
        val until = System.currentTimeMillis() + RESULT_WAIT_MS
        while (System.currentTimeMillis() < until) {
            val v = try {
                client.pinRequest(reqId)
            } catch (e: ApiException) {
                if (e.status == 404) return getString(R.string.pin_result_unknown) to true
                null
            } catch (_: IOException) {
                null
            }
            if (v == null) {
                Thread.sleep(POLL_MS)
                continue
            }
            if (v.state != PinUnlock.STATE_DELIVERED) return settle(v, triesBefore, secret) to true
            Thread.sleep(POLL_MS)
        }
        return getString(R.string.pin_result_unknown) to true
    }

    private fun refuse(v: PinView) {
        val client = prefs.client() ?: return
        if (!step.form) return
        pinField?.wipe()
        begin(R.string.sending_refusal)
        worker.execute {
            val msg = try {
                client.refusePin(v.id, "refused on the phone")
                getString(
                    when {
                        v.terminal != null -> R.string.pin_terminal_refused
                        v.ssh != null -> R.string.pin_ssh_refused
                        else -> R.string.pin_refused
                    },
                )
            } catch (e: Exception) {
                getString(R.string.pin_error, e.message ?: e.javaClass.simpleName)
            }
            runOnUiThread { done(msg, true) }
        }
    }

    private fun begin(msg: Int) {
        step.begin()
        status.text = getString(msg)
        render()
        Screens.toStatus(scroll)
    }

    private fun delivered(reqId: String) {
        step.sent()
        status.text = getString(R.string.pin_delivered)
        Notifications.cancelLogin(this, reqId)
        render()
    }

    private fun done(msg: String, end: Boolean) {
        step.finish(end)
        status.text = msg
        if (end) id?.let { Notifications.cancelLogin(this, it) }
        render()
        Screens.toStatus(scroll)
    }

    companion object {
        const val EXTRA_ID = "pin_id"
        private const val RESULT_WAIT_MS = 90_000L
        private const val POLL_MS = 2_000L
        private val deliveries = Executors.newCachedThreadPool()
    }
}
