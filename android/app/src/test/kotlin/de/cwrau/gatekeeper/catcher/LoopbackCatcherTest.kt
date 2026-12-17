package de.cwrau.gatekeeper.catcher

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket

class LoopbackCatcherTest {
    private fun freePort(): Int {
        val random = java.util.Random()
        repeat(100) {
            val port = 20000 + random.nextInt(12000)
            val free = listOf("127.0.0.1", "::1").all { h ->
                runCatching { ServerSocket(port, 1, InetAddress.getByName(h)).close() }.isSuccess
            }
            if (free) return port
        }
        throw IllegalStateException("no free port below the ephemeral range")
    }

    private fun get(port: Int, target: String): String {
        Socket("127.0.0.1", port).use { s ->
            s.soTimeout = 5000
            s.getOutputStream().write("GET $target HTTP/1.1\r\nHost: localhost:$port\r\n\r\n".toByteArray())
            return s.getInputStream().readBytes().toString(Charsets.UTF_8)
        }
    }

    @Test
    fun catchesOnlyTheMatchingCallback() {
        val port = freePort()
        val c = LoopbackCatcher(port, "/", "st4te")
        assertTrue(c.start())
        assertTrue(get(port, "/other?code=x&state=st4te").startsWith("HTTP/1.1 404"))
        assertTrue(get(port, "/?code=x&state=wrong").startsWith("HTTP/1.1 404"))
        assertTrue(get(port, "/?code=x&state=st4te&state=st4te").startsWith("HTTP/1.1 404"))
        assertTrue(get(port, "/?state=st4te").startsWith("HTTP/1.1 404"))
        val ok = get(port, "/?code=the%2Bcode&state=st4te")
        assertTrue(ok, ok.startsWith("HTTP/1.1 200"))
        assertTrue(ok.contains("close this tab"))
        assertFalse(ok.contains("location.replace"))
        assertEquals("http://localhost:$port/?code=the%2Bcode&state=st4te", c.await(1000))
        val after = runCatching { get(port, "/?code=y&state=st4te") }.getOrDefault("")
        assertFalse(after, after.startsWith("HTTP/"))
        assertEquals("http://localhost:$port/?code=the%2Bcode&state=st4te", c.await(10))
    }

    @Test
    fun theDonePageSendsTheBrowserBackToTheApp() {
        val port = freePort()
        val back = "de.cwrau.gatekeeper.debug://done"
        val c = LoopbackCatcher(port, "/", "s", returnTo = back)
        assertTrue(c.start())
        val ok = get(port, "/?code=x&state=s")
        assertTrue(ok, ok.contains("<meta http-equiv=\"refresh\" content=\"0;url=$back\">"))
        assertTrue(ok, ok.contains("location.replace(\"$back\")"))
        assertTrue(ok, ok.contains("<a href=\"$back\">"))
        assertTrue(ok.contains("close this tab"))
        c.close()
        for (bad in listOf("javascript:alert(1)", "https://example.com/", "de.cwrau.gatekeeper://done\"><script>", "x://done?a=b")) {
            assertThrows(bad, IllegalArgumentException::class.java) { LoopbackCatcher(port, "/", "s", returnTo = bad) }
        }
    }

    @Test
    fun matchRules() {
        val c = LoopbackCatcher(1, "/cb", "s")
        assertTrue(c.matches("/cb?code=a&state=s"))
        assertTrue(c.matches("/cb?state=s&error=x"))
        assertFalse(c.matches("/cb"))
        assertFalse(c.matches("/cb?code=a"))
        assertFalse(c.matches("/cb?code=a&code=b&state=s"))
        assertFalse(c.matches("/cb/?code=a&state=s"))
        assertFalse(c.matches("/cb?code=a&state=%s"))
        assertFalse(c.matches("http://evil/cb?code=a&state=s"))
        assertFalse(c.matches("/cb?code=a&state=s" + "x".repeat(LoopbackCatcher.MAX_TARGET)))
    }

    @Test
    fun errorCallbacksAreCaughtToo() {
        val port = freePort()
        val c = LoopbackCatcher(port, "/callback", "s")
        assertTrue(c.start())
        assertTrue(get(port, "/callback?error=access_denied&state=s").startsWith("HTTP/1.1 200"))
        assertEquals("http://localhost:$port/callback?error=access_denied&state=s", c.await(1000))
    }

    @Test
    fun portBusyIsReported() {
        val port = freePort()
        val taken = ServerSocket()
        taken.bind(InetSocketAddress(InetAddress.getByName("127.0.0.1"), port))
        taken.use {
            val c = LoopbackCatcher(port, "/", "s", hosts = listOf("127.0.0.1"))
            assertFalse(c.start())
            assertEquals(0, c.listening)
        }
    }

    @Test
    fun oneBusyLoopbackAddressRefusesTheWholePort() {
        val port = freePort()
        ServerSocket().use { taken ->
            taken.bind(InetSocketAddress(InetAddress.getByName("127.0.0.1"), port))
            val c = LoopbackCatcher(port, "/", "s", hosts = listOf("::1", "127.0.0.1"))
            assertFalse(c.start())
            assertEquals(0, c.listening)
            assertTrue(runCatching { ServerSocket(port, 1, InetAddress.getByName("::1")).close() }.isSuccess)
        }
    }

    @Test
    fun portIsFreeAsSoonAsACatchIsAwaited() {
        val port = freePort()
        repeat(50) { i ->
            val c = LoopbackCatcher(port, "/", "s$i")
            assertTrue("round $i: port still held by the previous catcher", c.start())
            assertTrue(get(port, "/?code=x&state=s$i").startsWith("HTTP/1.1 200"))
            c.await(1000)
        }
    }

    @Test
    fun closeReturnsOnlyOnceThePortIsFree() {
        val port = freePort()
        var busy = 0
        repeat(300) {
            val c = LoopbackCatcher(port, "/", "s", hosts = listOf("127.0.0.1"))
            assertTrue(c.start())
            Thread.sleep(1)
            c.close()
            val again = ServerSocket()
            again.reuseAddress = true
            try {
                again.bind(InetSocketAddress(InetAddress.getByName("127.0.0.1"), port), 16)
            } catch (_: java.net.BindException) {
                busy++
            } finally {
                again.close()
            }
        }
        assertEquals(0, busy)
    }

    @Test
    fun portCanBeReusedRightAfterACatch() {
        val port = freePort()
        val first = LoopbackCatcher(port, "/", "a", hosts = listOf("127.0.0.1"))
        assertTrue(first.start())
        get(port, "/?code=x&state=a")
        first.await(1000)
        val second = LoopbackCatcher(port, "/", "b", hosts = listOf("127.0.0.1"))
        assertTrue(second.start())
        second.close()
    }

    @Test
    fun timesOutWithoutACallback() {
        val port = freePort()
        val c = LoopbackCatcher(port, "/", "s", hosts = listOf("127.0.0.1"))
        assertTrue(c.start())
        assertNull(c.await(100))
        c.close()
    }
}
