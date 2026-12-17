package de.cwrau.gatekeeper.catcher

import java.io.InputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketException
import java.net.URLDecoder
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

class LoopbackCatcher(
    private val port: Int,
    private val path: String,
    private val state: String,
    private val hosts: List<String> = listOf("127.0.0.1", "::1"),
    private val returnTo: String? = null,
) {
    init {
        require(returnTo == null || RETURN_URI.matches(returnTo)) { "invalid return URI" }
    }

    private val sockets = ArrayList<ServerSocket>()
    private val acceptors = ArrayList<Thread>()
    private val caught = AtomicReference<String?>(null)
    private val done = CountDownLatch(1)
    @Volatile private var closed = false

    val listening: Int get() = sockets.size

    fun start(): Boolean {
        require(port in 1..65535) { "invalid port" }
        for (h in hosts) {
            val s = ServerSocket()
            try {
                s.reuseAddress = true
                s.bind(InetSocketAddress(InetAddress.getByName(h), port), 16)
                sockets.add(s)
            } catch (e: java.io.IOException) {
                s.close()
                close()
                sockets.clear()
                return false
            }
        }
        for (s in sockets) {
            acceptors.add(Thread({ acceptLoop(s) }, "gk-catcher-$port").apply { isDaemon = true })
        }
        acceptors.forEach { it.start() }
        return true
    }

    fun await(timeoutMs: Long): String? {
        done.await(timeoutMs, TimeUnit.MILLISECONDS)
        return caught.get()
    }

    fun close() {
        closed = true
        for (s in sockets) {
            try {
                s.close()
            } catch (_: java.io.IOException) {
            }
        }
        for (t in acceptors) {
            if (t === Thread.currentThread()) continue
            try {
                t.join(CLOSE_WAIT_MS)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                break
            }
        }
        done.countDown()
    }

    private fun acceptLoop(s: ServerSocket) {
        while (!closed) {
            val c = try {
                s.accept()
            } catch (_: SocketException) {
                return
            } catch (_: java.io.IOException) {
                return
            }
            if (closed) {
                try {
                    c.close()
                } catch (_: java.io.IOException) {
                }
                return
            }
            Thread({ handle(c) }, "gk-catcher-conn").apply { isDaemon = true }.start()
        }
    }

    private fun handle(c: Socket) {
        c.use { sock ->
            sock.soTimeout = 10_000
            val head = try {
                readHead(sock.getInputStream())
            } catch (_: java.io.IOException) {
                null
            } ?: return
            val line = head.substringBefore("\r\n")
            val parts = line.split(" ")
            val target = if (parts.size == 3 && parts[0] == "GET" && parts[2].startsWith("HTTP/1.")) parts[1] else null
            if (target != null && matches(target) && caught.compareAndSet(null, "http://localhost:$port$target")) {
                respond(sock, 200, donePage(returnTo))
                close()
            } else if (!closed) {
                respond(sock, 404, "not found\n")
            }
        }
    }

    internal fun matches(target: String): Boolean {
        if (!target.startsWith("/") || target.length > MAX_TARGET) return false
        val p = target.substringBefore('?')
        if (p != path) return false
        val q = if (target.contains('?')) target.substringAfter('?') else return false
        val params = HashMap<String, MutableList<String>>()
        for (kv in q.split('&')) {
            if (kv.isEmpty()) continue
            val k = decode(kv.substringBefore('=')) ?: return false
            val v = decode(if (kv.contains('=')) kv.substringAfter('=') else "") ?: return false
            params.getOrPut(k) { ArrayList() }.add(v)
        }
        val st = params["state"] ?: return false
        if (st.size != 1 || st[0] != state) return false
        val code = params["code"]
        val err = params["error"]
        return (code != null && code.size == 1) || (err != null && err.size == 1)
    }

    private fun decode(s: String): String? = try {
        URLDecoder.decode(s, "UTF-8")
    } catch (_: IllegalArgumentException) {
        null
    }

    private fun readHead(input: InputStream): String? {
        val buf = StringBuilder()
        while (buf.length < MAX_HEAD) {
            val b = input.read()
            if (b < 0) return null
            buf.append(b.toChar())
            if (buf.endsWith("\r\n\r\n")) return buf.toString()
        }
        return null
    }

    private fun respond(s: Socket, status: Int, body: String) {
        val bytes = body.toByteArray(Charsets.UTF_8)
        val reason = if (status == 200) "OK" else "Not Found"
        val type = if (status == 200) "text/html; charset=utf-8" else "text/plain; charset=utf-8"
        val head = "HTTP/1.1 $status $reason\r\nContent-Type: $type\r\nContent-Length: ${bytes.size}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n"
        try {
            s.getOutputStream().apply {
                write(head.toByteArray(Charsets.US_ASCII))
                write(bytes)
                flush()
            }
        } catch (_: java.io.IOException) {
        }
    }

    companion object {
        const val MAX_HEAD = 16 * 1024
        const val MAX_TARGET = 4 * 1024
        const val CLOSE_WAIT_MS = 2_000L
        private val RETURN_URI = Regex("^[a-z][a-z0-9.+-]*://[a-z]+$")

        fun donePage(returnTo: String?): String {
            val head = if (returnTo == null) "" else "<meta http-equiv=\"refresh\" content=\"0;url=$returnTo\">"
            val link = if (returnTo == null) "" else " <a href=\"$returnTo\">Back to gatekeeper</a>"
            val script = if (returnTo == null) "" else "<script>location.replace(\"$returnTo\")</script>"
            return "<!doctype html><html><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">$head<title>Done</title></head>" +
                "<body><h1>Done</h1><p>The login was caught. If gatekeeper did not open by itself, close this tab.$link</p>$script</body></html>"
        }
    }
}
