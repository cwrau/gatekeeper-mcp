package de.cwrau.gatekeeper

import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import de.cwrau.gatekeeper.RelayState.Phase
import de.cwrau.gatekeeper.api.Client
import de.cwrau.gatekeeper.catcher.LoopbackCatcher
import java.time.OffsetDateTime

class CatcherService : Service() {
    private val lock = Any()
    private var catcher: LoopbackCatcher? = null
    private var catcherId: String? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val id = intent?.getStringExtra(EXTRA_ID)
        val port = intent?.getIntExtra(EXTRA_PORT, 0) ?: 0
        val path = intent?.getStringExtra(EXTRA_PATH)
        val state = intent?.getStringExtra(EXTRA_STATE)
        val expires = intent?.getStringExtra(EXTRA_EXPIRES)
        val n = Notifications.listening(this, port)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(Notifications.LISTENING_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(Notifications.LISTENING_ID, n)
        }
        if (id == null || path == null || state == null || expires == null || port !in 1..65535) {
            stopIfIdle()
            return START_NOT_STICKY
        }
        synchronized(lock) {
            if (catcherId == id) return START_NOT_STICKY
            catcher?.close()
            catcher = null
            catcherId = null
        }
        val client = Prefs(this).client()
        if (client == null) {
            RelayState.set(RelayState.Status(id, Phase.FAILED, getString(R.string.not_enrolled)))
            stopIfIdle()
            return START_NOT_STICKY
        }
        val c = LoopbackCatcher(port, path, state, returnTo = ReturnActivity.uri(packageName))
        if (!c.start()) {
            RelayState.set(RelayState.Status(id, Phase.PORT_BUSY, getString(R.string.port_busy, port)))
            stopIfIdle()
            return START_NOT_STICKY
        }
        synchronized(lock) {
            catcher = c
            catcherId = id
        }
        RelayState.set(RelayState.Status(id, Phase.LISTENING, getString(R.string.listening, port)))
        val deadline = try {
            OffsetDateTime.parse(expires).toInstant().toEpochMilli()
        } catch (e: java.time.format.DateTimeParseException) {
            System.currentTimeMillis()
        }
        Thread({ run(c, client, id, deadline) }, "gk-relay").start()
        return START_NOT_STICKY
    }

    private fun current(c: LoopbackCatcher): Boolean = synchronized(lock) { catcher === c }

    private fun run(c: LoopbackCatcher, client: Client, id: String, deadline: Long) {
        val url = c.await(maxOf(0L, deadline - System.currentTimeMillis()))
        c.close()
        if (!current(c)) return
        val outcome = if (url == null) {
            RelayOutcome.Expired
        } else {
            RelayState.set(RelayState.Status(id, Phase.SENDING, getString(R.string.sending)))
            RelayOutcome.of { client.relay(id, url) }
        }
        Notifications.cancelLogin(this, id)
        val message = when (outcome) {
            RelayOutcome.Done -> null
            RelayOutcome.Expired -> getString(R.string.login_expired)
            is RelayOutcome.ToolRefused -> getString(R.string.tool_refused, outcome.status)
            is RelayOutcome.Refused -> getString(R.string.gatekeeper_refused, outcome.message)
            is RelayOutcome.Unreachable -> getString(R.string.gatekeeper_unreachable, outcome.message)
        }
        if (message == null) {
            RelayState.set(RelayState.Status(id, Phase.DONE, ""))
        } else {
            RelayState.set(RelayState.Status(id, if (outcome == RelayOutcome.Expired) Phase.EXPIRED else Phase.FAILED, message))
            Notifications.post(this, Notifications.RESULT_ID, Notifications.failed(this, message))
        }
        finish(c)
    }

    private fun finish(c: LoopbackCatcher) {
        synchronized(lock) {
            if (catcher !== c) return
            catcher = null
            catcherId = null
        }
        stopIfIdle()
    }

    private fun stopIfIdle() {
        synchronized(lock) {
            if (catcher != null) return
        }
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onDestroy() {
        synchronized(lock) {
            catcher?.close()
            catcher = null
            catcherId = null
        }
        super.onDestroy()
    }

    companion object {
        const val EXTRA_ID = "id"
        const val EXTRA_PORT = "port"
        const val EXTRA_PATH = "path"
        const val EXTRA_STATE = "state"
        const val EXTRA_EXPIRES = "expires"
    }
}
