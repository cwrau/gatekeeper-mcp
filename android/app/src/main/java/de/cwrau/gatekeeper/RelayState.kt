package de.cwrau.gatekeeper

import android.os.Handler
import android.os.Looper

object RelayState {
    enum class Phase { IDLE, LISTENING, PORT_BUSY, SENDING, DONE, FAILED, EXPIRED }

    data class Status(val itemId: String = "", val phase: Phase = Phase.IDLE, val message: String = "")

    private val main = Handler(Looper.getMainLooper())
    private val listeners = LinkedHashSet<(Status) -> Unit>()

    @Volatile var current: Status = Status()
        private set

    fun set(s: Status) {
        current = s
        main.post { for (l in listeners.toList()) l(s) }
    }

    fun listen(l: (Status) -> Unit) {
        listeners.add(l)
    }

    fun unlisten(l: (Status) -> Unit) {
        listeners.remove(l)
    }
}
