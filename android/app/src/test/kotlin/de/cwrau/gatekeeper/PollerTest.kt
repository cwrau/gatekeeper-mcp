package de.cwrau.gatekeeper

import de.cwrau.gatekeeper.api.Client
import de.cwrau.gatekeeper.api.FakeGatekeeper
import de.cwrau.gatekeeper.api.Queue
import de.cwrau.gatekeeper.api.SoftSigner
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

class PollerTest {
    private val hold = CountDownLatch(1)

    private fun enrolledAt(device: String, version: String, id: String): Client {
        val signer = SoftSigner()
        val gk = FakeGatekeeper(device, signer)
        gk.reply = { _, path, _ ->
            if (path.contains("wait=")) hold.await()
            200 to """{"version":"$version","browser_logins":[{"id":"$id","kind":"browser_login","tool":"kubectl","origin_host":"login.example.com","login_url":"https://login.example.com/auth","relay":true,"callback_port":18000,"callback_path":"/","state":"st","expires_at":"2026-12-17T10:00:00Z"}]}"""
        }
        return Client("https://gate.example.com", device, signer, gk.serverPub, gk)
    }

    @Test
    fun restartAfterReEnrollmentPollsTheNewEnrollmentOnly() {
        val seen = LinkedBlockingQueue<String>()
        val enrollment = AtomicReference(enrolledAt("old", "a".repeat(32), "aaaaaaaaaaaa"))
        val poller = Poller(
            newClient = { enrollment.get() },
            listener = object : Poller.Listener {
                override fun onQueue(q: Queue, live: () -> Boolean) {
                    if (live()) seen.add(q.items.single().id)
                }

                override fun onError(message: String, live: () -> Boolean) {
                    if (live()) seen.add("error: $message")
                }
            },
        )
        try {
            poller.start()
            assertEquals("aaaaaaaaaaaa", seen.poll(5, TimeUnit.SECONDS))

            enrollment.set(enrolledAt("new", "b".repeat(32), "bbbbbbbbbbbb"))
            poller.restart()
            assertEquals("bbbbbbbbbbbb", seen.poll(5, TimeUnit.SECONDS))
            assertNull(seen.poll(300, TimeUnit.MILLISECONDS))
        } finally {
            poller.stop()
            hold.countDown()
        }
    }

    private val quiet = object : Poller.Listener {
        override fun onQueue(q: Queue, live: () -> Boolean) {}
        override fun onError(message: String, live: () -> Boolean) {}
    }

    @Test
    fun startWhileRunningKeepsOnePoll() {
        val spawned = AtomicInteger()
        val poller = Poller(
            newClient = {
                runCatching { hold.await() }
                null
            },
            listener = quiet,
            spawn = { r -> spawned.incrementAndGet(); Thread(r).also { it.start() } },
        )
        try {
            poller.start()
            poller.start()
            assertEquals(1, spawned.get())
            poller.stop()
            poller.start()
            assertEquals(2, spawned.get())
        } finally {
            poller.stop()
            hold.countDown()
        }
    }

    @Test
    fun aPollThatEndedOnItsOwnCanStartAgain() {
        val ended = LinkedBlockingQueue<Boolean>()
        val spawned = AtomicInteger()
        val poller = Poller(
            newClient = { null },
            listener = quiet,
            spawn = { r ->
                spawned.incrementAndGet()
                Thread {
                    r.run()
                    ended.add(true)
                }.also { it.start() }
            },
        )
        poller.start()
        assertEquals(true, ended.poll(5, TimeUnit.SECONDS))
        poller.start()
        assertEquals(2, spawned.get())
        assertEquals(true, ended.poll(5, TimeUnit.SECONDS))
    }
}
