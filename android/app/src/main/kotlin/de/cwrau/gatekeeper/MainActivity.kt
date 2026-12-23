package de.cwrau.gatekeeper

import android.Manifest
import android.app.Activity
import android.app.NotificationManager
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Typeface
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.text.InputFilter
import android.text.InputType
import android.util.Log
import android.view.View
import android.view.ViewGroup
import android.view.WindowInsets
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.browser.customtabs.CustomTabsClient
import androidx.browser.customtabs.CustomTabsIntent
import com.google.zxing.integration.android.IntentIntegrator
import de.cwrau.gatekeeper.RelayState.Phase
import de.cwrau.gatekeeper.api.ActionItem
import de.cwrau.gatekeeper.api.ApprovalItem
import de.cwrau.gatekeeper.api.Approvals
import de.cwrau.gatekeeper.api.Client
import de.cwrau.gatekeeper.api.EnrollPayload
import de.cwrau.gatekeeper.api.PinItem
import de.cwrau.gatekeeper.api.PinUnlock
import de.cwrau.gatekeeper.api.Queue
import de.cwrau.gatekeeper.api.QueueItem
import de.cwrau.gatekeeper.sign.SigningItem
import de.cwrau.gatekeeper.sign.Visible
import org.unifiedpush.android.connector.UnifiedPush
import java.net.URI
import java.time.Duration
import java.time.Instant
import java.time.OffsetDateTime
import java.util.Base64

class MainActivity : Activity() {
    private lateinit var prefs: Prefs
    private lateinit var content: LinearLayout
    private lateinit var status: TextView
    private var pendingEnroll: EnrollPayload? = null
    private var queue: Queue? = null
    private var pendingLogin: QueueItem? = null
    private var tabOpenedFor: String? = null
    private var resumed = false

    private val relayListener: (RelayState.Status) -> Unit = { s -> onRelayStatus(s) }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        prefs = Prefs(this)
        Notifications.channels(this)
        val scroll = ScrollView(this)
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            val pad = dp(16)
            setPadding(pad, pad, pad, pad)
        }
        scroll.addView(root)
        applyInsets(scroll)
        root.addView(TextView(this).apply {
            text = getString(R.string.app_name)
            textSize = 22f
            setTypeface(typeface, Typeface.BOLD)
        })
        status = TextView(this).apply { setPadding(0, dp(8), 0, dp(8)) }
        root.addView(status)
        content = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        root.addView(content)
        setContentView(scroll)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 1)
        }
        handleIntent(intent)
        render()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleIntent(intent)
        render()
    }

    private fun handleIntent(i: Intent?) {
        if (i == null || !BuildConfig.ALLOW_CONNECT_OVERRIDE) return
        i.getStringExtra(EXTRA_CONNECT)?.let { prefs.connect = it.ifEmpty { null } }
        i.getStringExtra(EXTRA_ENROLL)?.let { offerEnrollment(it) }
    }

    override fun onResume() {
        super.onResume()
        resumed = true
        RelayState.listen(relayListener)
        onRelayStatus(RelayState.current)
        startPolling()
    }

    override fun onPause() {
        resumed = false
        RelayState.unlisten(relayListener)
        stopPolling()
        super.onPause()
    }

    private fun dp(v: Int): Int = (v * resources.displayMetrics.density).toInt()

    private fun applyInsets(v: View) {
        v.setOnApplyWindowInsetsListener { view, insets ->
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                val b = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout() or WindowInsets.Type.ime())
                view.setPadding(b.left, b.top, b.right, b.bottom)
            } else {
                @Suppress("DEPRECATION")
                view.setPadding(insets.systemWindowInsetLeft, insets.systemWindowInsetTop, insets.systemWindowInsetRight, insets.systemWindowInsetBottom)
            }
            insets
        }
    }

    private fun button(label: String, onClick: () -> Unit): Button = Button(this).apply {
        text = label
        isAllCaps = false
        setOnClickListener { onClick() }
        layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
    }

    private fun text(s: String): TextView = TextView(this).apply {
        text = s
        setPadding(0, dp(6), 0, dp(6))
    }

    private fun render() {
        content.removeAllViews()
        val offer = pendingEnroll
        if (offer != null) {
            content.addView(text(getString(R.string.enroll_offer, offer.name, URI(offer.origin).host)))
            content.addView(text(getString(R.string.enroll_server_key, offer.serverKeyShort)))
            content.addView(button(getString(R.string.enroll_confirm)) { enroll(offer) })
            content.addView(button(getString(R.string.cancel)) {
                pendingEnroll = null
                render()
            })
            return
        }
        if (!prefs.enrolled) {
            content.addView(text(getString(R.string.not_enrolled_hint)))
            content.addView(button(getString(R.string.scan)) { scan() })
            content.addView(text(getString(R.string.enter_code_hint)))
            val field = EditText(this).apply {
                hint = getString(R.string.enter_code_field)
                contentDescription = getString(R.string.enter_code_field)
                inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS or InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
                importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
                isSingleLine = true
                filters = arrayOf(InputFilter.LengthFilter(EnrollPayload.MAX_INPUT))
                layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
            }
            content.addView(field)
            content.addView(button(getString(R.string.enter_code_continue)) {
                val code = field.text.toString()
                field.text.clear()
                offerEnrollment(code)
                render()
            })
            return
        }
        content.addView(text(getString(R.string.enrolled_as, prefs.name, URI(prefs.origin).host)))
        if (!getSystemService(NotificationManager::class.java).areNotificationsEnabled()) {
            content.addView(text(getString(R.string.notifications_off)))
        }
        val q = queue
        if (q == null) {
            content.addView(text(getString(R.string.loading)))
        } else if (q.nothingWaiting) {
            content.addView(text(getString(R.string.nothing_waiting)))
        } else {
            for (p in q.pinUnlocks) if (p.state == PinUnlock.STATE_WAITING) renderPin(p)
            for (a in q.approvals) renderApproval(a)
            for (s in q.signing) renderSigning(s)
            for (item in q.items) renderItem(item)
            for (a in q.shownActions) renderAction(a)
        }
        renderSavedPins()
        content.addView(button(getString(if (prefs.push == null) R.string.push_setup else R.string.push_change)) { setupPush(true) })
        content.addView(button(getString(R.string.forget)) {
            poller.stop()
            prefs.forget()
            enrollmentChanged()
        })
    }

    private fun renderSavedPins() {
        val vault = SavedPins.vault(this)
        val saved = vault.all()
        if (saved.isEmpty()) return
        content.addView(text(getString(R.string.saved_pins)))
        for ((serial, pin) in saved) {
            content.addView(button(getString(R.string.saved_pin_forget, SavedPins.card(this, pin.name, serial))) {
                vault.forget(serial)
                status.text = getString(R.string.saved_pin_forgotten)
                render()
            })
        }
    }

    private fun renderItem(item: QueueItem) {
        val left = timeLeft(item)
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, dp(12), 0, dp(12))
        }
        box.addView(TextView(this).apply {
            text = getString(R.string.login_title, item.tool)
            setTypeface(typeface, Typeface.BOLD)
        })
        val detail = if (item.relay) {
            getString(R.string.item_relay, item.originHost, item.callbackPort, left)
        } else {
            getString(R.string.item_open_only, item.originHost, left)
        }
        box.addView(text(detail))
        if (item.relay) {
            box.addView(button(getString(R.string.log_in)) { logIn(item) }.apply { isEnabled = pendingLogin == null })
        } else {
            box.addView(button(getString(R.string.open_login)) { openLogin(item) })
        }
        content.addView(box)
    }

    private fun renderSigning(s: SigningItem) {
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, dp(12), 0, dp(12))
        }
        box.addView(TextView(this).apply {
            text = getString(R.string.signing_item, Visible.text(s.repo, keepNewlines = false), timeLeft(s.expiresAt))
            setTypeface(typeface, Typeface.BOLD)
        })
        box.addView(button(getString(R.string.review_and_sign)) {
            startActivity(Intent(this, SignActivity::class.java).putExtra(SignActivity.EXTRA_ID, s.id))
        })
        content.addView(box)
    }

    private fun renderPin(p: PinItem) {
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, dp(12), 0, dp(12))
        }
        box.addView(TextView(this).apply {
            text = getString(R.string.pin_item, Visible.text(p.label, keepNewlines = false), timeLeft(p.expiresAt))
            setTypeface(typeface, Typeface.BOLD)
        })
        box.addView(button(getString(R.string.review_pin)) {
            startActivity(Intent(this, PinActivity::class.java).putExtra(PinActivity.EXTRA_ID, p.id))
        })
        content.addView(box)
    }

    private fun renderApproval(a: ApprovalItem) {
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, dp(12), 0, dp(12))
        }
        box.addView(TextView(this).apply {
            text = getString(R.string.approval_item, Visible.text(a.tool, keepNewlines = false), a.sessionName, timeLeft(a.expiresAt))
            setTypeface(typeface, Typeface.BOLD)
        })
        a.aoe?.let { box.addView(SessionLink.view(this, it)) }
        box.addView(button(getString(R.string.review_approval)) {
            startActivity(Intent(this, ApprovalActivity::class.java).putExtra(ApprovalActivity.EXTRA_ID, a.id))
        })
        content.addView(box)
    }

    private fun renderAction(a: ActionItem) {
        val origin = prefs.origin ?: return
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, dp(12), 0, dp(12))
        }
        box.addView(TextView(this).apply {
            text = getString(R.string.action_item, Visible.text(a.summary, keepNewlines = false), timeLeft(a.expiresAt))
            setTypeface(typeface, Typeface.BOLD)
        })
        box.addView(button(getString(R.string.open_in_browser)) { openUrl(Approvals.actionUrl(origin, a.id)) })
        content.addView(box)
    }

    private fun timeLeft(item: QueueItem): String = timeLeft(item.expiresAt)

    private fun timeLeft(expiresAt: String): String = try {
        val d = Duration.between(Instant.now(), OffsetDateTime.parse(expiresAt).toInstant())
        if (d.isNegative) getString(R.string.expired) else getString(R.string.minutes_left, d.toMinutes(), d.seconds % 60)
    } catch (e: java.time.format.DateTimeParseException) {
        ""
    }

    private fun scan() {
        IntentIntegrator(this)
            .setDesiredBarcodeFormats(IntentIntegrator.QR_CODE)
            .setPrompt(getString(R.string.scan_prompt))
            .setBeepEnabled(false)
            .setOrientationLocked(true)
            .initiateScan()
    }

    @Deprecated("Activity result API of the framework Activity")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        val r = IntentIntegrator.parseActivityResult(requestCode, resultCode, data)
        if (r == null) {
            @Suppress("DEPRECATION")
            super.onActivityResult(requestCode, resultCode, data)
            return
        }
        r.contents?.let { offerEnrollment(it) }
        render()
    }

    private fun offerEnrollment(text: String) {
        pendingEnroll = try {
            EnrollPayload.parse(text)
        } catch (e: IllegalArgumentException) {
            status.text = getString(R.string.bad_code, e.message ?: "")
            null
        }
    }

    private fun enroll(p: EnrollPayload) {
        status.text = getString(R.string.enrolling)
        pendingEnroll = null
        poller.stop()
        render()
        Thread({
            val msg = try {
                val signer = KeystoreSigner.fresh()
                val confirm = ConfirmKey.fresh()
                val bootstrap = Client(p.origin, p.name, signer, null, connect = prefs.connect)
                val key = bootstrap.fetchServerKey(p.serverKeySha256)
                val returned = bootstrap.enroll(p.token, key, prefs.push, confirm)
                if (!Base64.getDecoder().decode(returned).contentEquals(key)) throw SecurityException("server key changed during enrollment")
                prefs.saveEnrollment(p.origin, p.name, key)
                getString(R.string.enrolled)
            } catch (e: Exception) {
                prefs.forget()
                getString(R.string.enroll_failed, e.message ?: e.javaClass.simpleName)
            }
            runOnUiThread {
                status.text = msg
                enrollmentChanged()
                if (prefs.enrolled) setupPush(false)
            }
        }, "gk-enroll").start()
    }

    private fun setupPush(pick: Boolean) {
        val then: (Boolean) -> Unit = { ok ->
            if (ok) {
                UnifiedPush.register(this, "default", null, null)
            } else {
                status.text = getString(R.string.no_distributor)
            }
        }
        if (pick) UnifiedPush.tryPickDistributor(this, then) else UnifiedPush.tryUseCurrentOrDefaultDistributor(this, then)
    }

    private fun startPolling() {
        if (prefs.enrolled) poller.start()
    }

    private fun stopPolling() {
        poller.stop()
    }

    private fun enrollmentChanged() {
        poller.stop()
        stopService(Intent(this, CatcherService::class.java))
        RelayState.set(RelayState.Status())
        queue = null
        pendingLogin = null
        tabOpenedFor = null
        render()
        if (resumed) startPolling()
    }

    private val poller = Poller(
        newClient = { t -> prefs.client(t) },
        listener = object : Poller.Listener {
            override fun onQueue(q: Queue, live: () -> Boolean) {
                prefs.markNotified(q.items.map { it.id } + q.signing.map { it.id } + q.approvals.map { it.id } + q.pinUnlocks.filter { it.state == PinUnlock.STATE_WAITING }.map { it.id })
                runOnUiThread {
                    if (!live()) return@runOnUiThread
                    queue = q
                    if (pendingLogin == null) render()
                }
            }

            override fun onError(message: String, live: () -> Boolean) {
                runOnUiThread { if (live()) status.text = getString(R.string.queue_error, message) }
            }
        },
    )

    private fun logIn(item: QueueItem) {
        if (pendingLogin != null) return
        pendingLogin = item
        render()
        status.text = getString(R.string.starting_listener)
        val i = Intent(this, CatcherService::class.java)
            .putExtra(CatcherService.EXTRA_ID, item.id)
            .putExtra(CatcherService.EXTRA_PORT, item.callbackPort)
            .putExtra(CatcherService.EXTRA_PATH, item.callbackPath)
            .putExtra(CatcherService.EXTRA_STATE, item.state)
            .putExtra(CatcherService.EXTRA_EXPIRES, item.expiresAt)
        startForegroundService(i)
    }

    private fun onRelayStatus(s: RelayState.Status) {
        if (s.phase != Phase.IDLE) status.text = s.message
        val p = pendingLogin ?: return
        if (s.itemId != p.id) return
        when (s.phase) {
            Phase.LISTENING -> if (tabOpenedFor != p.id) {
                tabOpenedFor = p.id
                openLogin(p)
            }
            Phase.PORT_BUSY, Phase.DONE, Phase.FAILED, Phase.EXPIRED -> {
                pendingLogin = null
                render()
            }
            else -> {}
        }
    }

    private fun openLogin(item: QueueItem) {
        val client = prefs.client()
        if (client != null) {
            Thread({
                try {
                    client.loginOpened(item.id)
                } catch (e: Exception) {
                    Log.w("gatekeeper", "telling gatekeeper about the opened login failed: ${e.javaClass.simpleName}")
                }
            }, "gk-opened").start()
        }
        openUrl(item.loginUrl)
    }

    private fun openUrl(url: String) {
        val u = Uri.parse(url)
        if (u.scheme != "https") {
            status.text = getString(R.string.not_https)
            return
        }
        val tab = CustomTabsIntent.Builder().setShowTitle(true).build()
        val pkg = CustomTabsClient.getPackageName(this, null)
        if (pkg != null) {
            tab.intent.setPackage(pkg)
            tab.launchUrl(this, u)
        } else {
            startActivity(Intent(Intent.ACTION_VIEW, u))
        }
    }

    companion object {
        const val EXTRA_ITEM = "item"
        const val EXTRA_ENROLL = "enroll"
        const val EXTRA_CONNECT = "connect"
    }
}
