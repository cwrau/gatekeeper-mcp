package de.cwrau.gatekeeper

import de.cwrau.gatekeeper.api.ApiException
import de.cwrau.gatekeeper.api.Client
import de.cwrau.gatekeeper.api.HttpTransport
import de.cwrau.gatekeeper.api.Queue
import java.util.concurrent.atomic.AtomicInteger

class Poller(
    private val newClient: (HttpTransport) -> Client?,
    private val listener: Listener,
    private val spawn: (Runnable) -> Thread = { r -> Thread(r, "gk-poll").also { it.start() } },
    private val cancel: (Runnable) -> Unit = { r -> Thread(r, "gk-poll-cancel").start() },
    private val pause: (Long) -> Boolean = { ms ->
        try {
            Thread.sleep(ms)
            true
        } catch (_: InterruptedException) {
            false
        }
    },
) {
    interface Listener {
        fun onQueue(q: Queue, live: () -> Boolean)
        fun onError(message: String, live: () -> Boolean)
    }

    private class Run(val gen: Int, val transport: HttpTransport) {
        var thread: Thread? = null
    }

    private val gen = AtomicInteger()
    private var current: Run? = null

    @Synchronized
    fun start() {
        if (current != null) return
        val r = Run(gen.incrementAndGet(), HttpTransport())
        current = r
        r.thread = spawn(Runnable { loop(r) })
    }

    @Synchronized
    fun stop() {
        val r = current ?: return
        current = null
        gen.incrementAndGet()
        r.thread?.interrupt()
        cancel(Runnable { r.transport.cancel() })
    }

    @Synchronized
    fun restart() {
        stop()
        start()
    }

    private fun loop(r: Run) {
        try {
            poll(r)
        } finally {
            synchronized(this) {
                if (current === r) current = null
            }
        }
    }

    private fun poll(r: Run) {
        val live = { gen.get() == r.gen }
        val client = newClient(r.transport) ?: return
        var seen: String? = null
        while (live()) {
            try {
                val q = client.queue(if (seen == null) 0 else LONG_POLL_SECONDS, seen)
                if (!live()) return
                seen = q.version
                listener.onQueue(q, live)
            } catch (e: Exception) {
                if (!live()) return
                listener.onError(e.message ?: e.javaClass.simpleName, live)
                if (!pause(if (e is ApiException) 10_000 else 5_000)) return
                if (e !is ApiException || e.status == 401) seen = null
            }
        }
    }

    companion object {
        const val LONG_POLL_SECONDS = 45
    }
}
