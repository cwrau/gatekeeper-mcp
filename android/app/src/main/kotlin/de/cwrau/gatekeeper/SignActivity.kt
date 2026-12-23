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
import com.yubico.yubikit.android.YubiKitManager
import com.yubico.yubikit.android.transport.usb.UsbConfiguration
import com.yubico.yubikit.android.transport.usb.UsbYubiKeyDevice
import com.yubico.yubikit.core.smartcard.SmartCardConnection
import com.yubico.yubikit.openpgp.OpenPgpSession
import de.cwrau.gatekeeper.api.ApiException
import de.cwrau.gatekeeper.sign.BadCommitException
import de.cwrau.gatekeeper.sign.Batch
import de.cwrau.gatekeeper.sign.CardRefusedException
import de.cwrau.gatekeeper.sign.ClientSignApi
import de.cwrau.gatekeeper.sign.CommitObject
import de.cwrau.gatekeeper.sign.Entry
import de.cwrau.gatekeeper.sign.SignEngine
import de.cwrau.gatekeeper.sign.SignView
import de.cwrau.gatekeeper.sign.TagObject
import de.cwrau.gatekeeper.sign.Visible
import de.cwrau.gatekeeper.sign.YubiCard
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.concurrent.Executors

class SignActivity : Activity() {
    private lateinit var prefs: Prefs
    private lateinit var content: LinearLayout
    private lateinit var status: TextView
    private lateinit var yubikit: YubiKitManager
    private val worker = Executors.newSingleThreadExecutor()
    private var id: String? = null
    private var view: SignView? = null
    private var blocked: String? = null
    private var committer: String? = null
    private var device: UsbYubiKeyDevice? = null
    private var cardText: String? = null
    private var pinField: PinField? = null
    private lateinit var scroll: ScrollView
    private val step = Step()
    @Volatile private var alive = true

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE or WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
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
            text = getString(R.string.sign_title)
            textSize = 22f
            setTypeface(typeface, Typeface.BOLD)
        })
        status = TextView(this).apply { setPadding(0, dp(8), 0, dp(8)) }
        root.addView(status)
        content = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        root.addView(content)
        setContentView(scroll)
        id = intent.getStringExtra(EXTRA_ID)
        yubikit = YubiKitManager(this)
        yubikit.startUsbDiscovery(UsbConfiguration()) { dev -> onCard(dev) }
        load()
        render()
    }

    override fun onDestroy() {
        alive = false
        yubikit.stopUsbDiscovery()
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
                val v = prefs.client()?.signRequest(reqId) ?: throw IllegalStateException(getString(R.string.not_enrolled))
                val (problem, who) = check(v)
                runOnUiThread {
                    view = v
                    blocked = problem
                    committer = who
                    render()
                }
                null
            } catch (e: ApiException) {
                if (e.status == 404) getString(R.string.sign_gone) else getString(R.string.sign_error, e.message ?: "")
            } catch (e: Exception) {
                getString(R.string.sign_error, e.message ?: e.javaClass.simpleName)
            }
            if (msg != null) runOnUiThread { status.text = msg }
        }
    }

    private fun countText(entries: List<Entry>): String = EntryViews.countText(this, entries)

    private fun buttonText(entries: List<Entry>): String =
        if (entries.firstOrNull()?.isTag == true) getString(R.string.sign_button_tag) else resources.getQuantityString(R.plurals.sign_button, entries.size, entries.size)

    private fun check(v: SignView): Pair<String?, String?> {
        if (v.accepted) return getString(R.string.sign_accepted_elsewhere, v.device) to null
        val cur = v.current ?: return getString(R.string.sign_nothing_waiting) to null
        if (cur.index != v.start) return getString(R.string.sign_nothing_waiting) to null
        return try {
            val entry = v.entry(cur.index)
            val who = if (entry?.isTag == true) {
                TagObject.parse(cur.payload).requireMatches(entry)
                null
            } else {
                Batch(v.start, v.entries).apply { check(cur.index, CommitObject.parse(cur.payload)) }.committer
            }
            (if (!ConfirmKey.supported || ConfirmKey.publicKeyDer() == null) getString(R.string.sign_needs_confirm_key) else null) to who
        } catch (e: IllegalArgumentException) {
            e.message to null
        }
    }

    private fun onCard(dev: UsbYubiKeyDevice) {
        runOnUiThread {
            device = dev
            cardText = getString(R.string.card_reading)
            render()
        }
        dev.setOnClosed {
            runOnUiThread {
                if (device === dev) {
                    device = null
                    cardText = null
                    render()
                }
            }
        }
        dev.requestConnection(SmartCardConnection::class.java) { r ->
            val t = try {
                val card = YubiCard(OpenPgpSession(r.value))
                val v = view
                val match = v?.let { card.signingPublicKey()?.let { k -> it.key(k) } }
                when {
                    v == null -> getString(R.string.card_seen, card.serial, card.pinTriesLeft())
                    match == null -> getString(R.string.card_wrong_key, card.serial)
                    else -> getString(R.string.card_ok, card.serial, match.fingerprint, card.pinTriesLeft())
                }
            } catch (e: Exception) {
                getString(R.string.card_error, e.message ?: e.javaClass.simpleName)
            }
            runOnUiThread {
                cardText = t
                render()
            }
        }
    }

    private fun render() {
        val typing = pinField?.hasFocus() == true
        content.removeAllViews()
        val v = view
        if (v == null) {
            if (status.text.isNullOrEmpty()) status.text = getString(R.string.loading)
            return
        }
        val repo = Visible.text(v.repo, keepNewlines = false)
        val host = Visible.text(v.host, keepNewlines = false)
        val aoe = v.aoe
        if (aoe != null) {
            content.addView(text(getString(R.string.sign_where_aoe, repo, host)))
            content.addView(SessionLink.view(this, aoe))
        } else {
            content.addView(text(getString(R.string.sign_where, repo, Visible.text(v.session, keepNewlines = false), host)))
        }
        if (!step.details) {
            content.addView(text(cardText ?: getString(R.string.card_plug_in), bold = true))
            return
        }
        content.addView(text(getString(R.string.sign_when, time(v.signedAt), v.expiresAt)))
        committer?.let { content.addView(text(getString(R.string.sign_committer, Visible.text(it, keepNewlines = false)))) }
        content.addView(text(countText(v.entries), bold = true))
        for ((i, e) in v.entries.withIndex()) content.addView(EntryViews.entry(this, v.start + i, e))
        val problem = blocked
        if (problem != null) {
            content.addView(text(problem, bold = true))
        }
        content.addView(text(cardText ?: getString(R.string.card_plug_in), bold = true))
        if (step.close) {
            content.addView(button(getString(R.string.close), true) { finish() })
            return
        }
        val field = pinField ?: PinField(this).also { pinField = it }
        content.addView(field)
        if (typing) field.focusInput()
        val canSign = problem == null && device != null
        content.addView(button(buttonText(v.entries), canSign) {
            if (!step.form) return@button
            val chars = field.take()
            if (chars.isEmpty()) {
                status.text = getString(R.string.card_pin_empty)
            } else {
                confirmAndSign(v, chars)
            }
        })
        content.addView(button(getString(R.string.sign_refuse), true) { refuse(v) })
    }

    private fun begin(msg: Int) {
        step.begin()
        status.text = getString(msg)
        render()
        Screens.toStatus(scroll)
    }

    private fun done(msg: String, end: Boolean) {
        step.finish(end)
        status.text = msg
        render()
        Screens.toStatus(scroll)
    }

    private fun time(unix: Long): String =
        DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss").withZone(ZoneId.systemDefault()).format(Instant.ofEpochSecond(unix))

    private fun confirmAndSign(v: SignView, pin: CharArray) {
        val sig = try {
            ConfirmKey.signature()
        } catch (_: KeyPermanentlyInvalidatedException) {
            null
        }
        val pub = ConfirmKey.publicKeyDer()
        if (sig == null || pub == null || Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
            pin.fill('\u0000')
            status.text = getString(R.string.sign_needs_confirm_key)
            return
        }
        begin(R.string.confirming)
        val prompt = BiometricPrompt.Builder(this)
            .setTitle(getString(R.string.sign_confirm_title))
            .setSubtitle(countText(v.entries))
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG or BiometricManager.Authenticators.DEVICE_CREDENTIAL)
            .build()
        prompt.authenticate(BiometricPrompt.CryptoObject(sig), CancellationSignal(), mainExecutor, object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                val s = result.cryptoObject?.signature
                if (s == null) {
                    stop(pin, getString(R.string.sign_error, "no confirmation"))
                    return
                }
                sign(v, pin, AuthorizedSigner(s, pub))
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                stop(pin, getString(R.string.sign_not_confirmed, errString))
            }
        })
    }

    private fun stop(pin: CharArray, msg: String) {
        pin.fill('\u0000')
        done(msg, false)
    }

    private fun sign(v: SignView, pin: CharArray, confirm: AuthorizedSigner) {
        val dev = device
        val client = prefs.client()
        if (dev == null || client == null) {
            stop(pin, getString(R.string.card_plug_in))
            return
        }
        status.text = getString(R.string.sign_running)
        dev.requestConnection(SmartCardConnection::class.java) { r ->
            val msg = try {
                val card = YubiCard(OpenPgpSession(r.value))
                val engine = SignEngine(ClientSignApi(client) { alive }, v)
                val p = engine.run(card, pin, confirm) { p ->
                    runOnUiThread { status.text = getString(R.string.sign_progress, p.signed, p.total, p.counter) }
                }
                if (p.signed == p.total) {
                    getString(R.string.sign_done, p.signed, p.counter)
                } else {
                    getString(R.string.sign_partial, p.signed, p.total)
                }
            } catch (e: CardRefusedException) {
                getString(R.string.sign_card_refused, e.message ?: "")
            } catch (e: BadCommitException) {
                getString(R.string.sign_stopped, e.message ?: "")
            } catch (e: com.yubico.yubikit.core.application.InvalidPinException) {
                getString(R.string.sign_wrong_pin, e.attemptsRemaining)
            } catch (e: Exception) {
                getString(R.string.sign_error, e.message ?: e.javaClass.simpleName)
            } finally {
                pin.fill('\u0000')
            }
            runOnUiThread { done(msg, true) }
        }
    }

    private fun refuse(v: SignView) {
        val client = prefs.client() ?: return
        if (!step.form) return
        pinField?.wipe()
        begin(R.string.sending_refusal)
        worker.execute {
            val msg = try {
                client.refuseSign(v.id, "refused on the phone")
                getString(R.string.sign_refused)
            } catch (e: Exception) {
                getString(R.string.sign_error, e.message ?: e.javaClass.simpleName)
            }
            runOnUiThread { done(msg, true) }
        }
    }

    companion object {
        const val EXTRA_ID = "sign_id"
    }
}
