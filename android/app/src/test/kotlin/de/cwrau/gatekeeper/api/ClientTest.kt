package de.cwrau.gatekeeper.api

import com.google.crypto.tink.subtle.Ed25519Sign
import com.google.crypto.tink.subtle.Ed25519Verify
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.Base64

class SoftSigner : RequestSigner {
    private val kp = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
    override val publicKeyDer: ByteArray = kp.public.encoded
    val public: ECPublicKey get() = kp.public as ECPublicKey
    override fun sign(message: ByteArray): ByteArray = Signature.getInstance("SHA256withECDSA").run {
        initSign(kp.private)
        update(message)
        sign()
    }
}

class FakeGatekeeper(private val device: String, private val signer: SoftSigner) : Transport {
    val seed = ByteArray(32) { 1 }
    private val server = Ed25519Sign.KeyPair.newKeyPairFromSeed(seed)
    val serverPub: ByteArray = server.publicKey
    var reply: (method: String, path: String, body: ByteArray?) -> Pair<Int, String> = { _, _, _ -> 200 to "{}" }
    var tamper = false
    var unsigned = false
    var lastHeaders: Map<String, String> = emptyMap()
    var lastUrl = ""

    override fun execute(method: String, url: String, headers: Map<String, String>, body: ByteArray?): HttpResult {
        lastHeaders = headers
        lastUrl = url
        val path = url.substringAfter("://").let { "/" + it.substringAfter("/") }
        val sign = Ed25519Sign(server.privateKey)
        if (path.startsWith("/device/v1/server-key")) {
            val nonce = path.substringAfter("nonce=")
            val b = (JSONObject().put("server_key", Base64.getEncoder().encodeToString(serverPub)).toString() + "\n").toByteArray()
            val sig = sign.sign(Protocol.serverKeyMessage(nonce, Protocol.sha256Hex(b)))
            return HttpResult(200, mapOf("x-gk-resp-sig" to Base64.getEncoder().encodeToString(sig)), b)
        }
        val msg = Protocol.requestMessage(device, method, path, headers.getValue(Protocol.HEADER_TIME), headers.getValue(Protocol.HEADER_NONCE), headers.getValue(Protocol.HEADER_BODY_SHA256))
        val ok = Signature.getInstance("SHA256withECDSA").run {
            initVerify(signer.public)
            update(msg)
            verify(Base64.getDecoder().decode(headers.getValue(Protocol.HEADER_SIGNATURE)))
        }
        assertTrue("request signature", ok)
        assertEquals(Protocol.sha256Hex(body ?: ByteArray(0)), headers[Protocol.HEADER_BODY_SHA256])
        val (status, text) = reply(method, path, body)
        val b = (text + "\n").toByteArray()
        if (unsigned) return HttpResult(status, emptyMap(), b)
        val rs = sign.sign(Protocol.responseMessage(device, headers.getValue(Protocol.HEADER_NONCE), method, path, status, Protocol.sha256Hex(b)))
        val out = if (tamper) (text + " \n").toByteArray() else b
        return HttpResult(status, mapOf("x-gk-resp-sig" to Base64.getEncoder().encodeToString(rs)), out)
    }
}

class ClientTest {
    private val signer = SoftSigner()
    private val gk = FakeGatekeeper("phone", signer)
    private val origin = "https://gate.example.com"

    @Test
    fun goVectorVerifies() {
        val pub = Base64.getDecoder().decode("iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w=")
        val body = "{\"version\":\"x\",\"browser_logins\":[]}\n".toByteArray()
        val bh = Protocol.sha256Hex(body)
        Ed25519Verify(pub).verify(
            Base64.getDecoder().decode("CIsRCWuTb9PwzhHtt6B9RWUipn3nQzTKzgJq1/ALxFyKttt1dsObgJ20t9MMo+jxNXCa0RSVyOXJ1DhK4CfwCQ=="),
            Protocol.responseMessage("phone", "0123456789abcdef0123456789abcdef", "GET", "/device/v1/queue", 200, bh),
        )
        Ed25519Verify(pub).verify(
            Base64.getDecoder().decode("H4gcLxAMLcLfhuxagcij40N06QYvVUUnkc7k8j2OqaG23U4lCNZ1+ORu9XfdHqy37LC+XoCeuzIPMlRLScZFDA=="),
            Protocol.serverKeyMessage("0123456789abcdef0123456789abcdef", bh),
        )
        assertEquals("34750f98bd59fcfc946da45aaabe933be154a4b5094e1c4abf42866505f3c97e", Protocol.sha256Hex(pub))
    }

    @Test
    fun enrollmentPinsTheScannedServerKey() {
        val c = Client(origin, "phone", signer, null, gk)
        val key = c.fetchServerKey(Protocol.sha256Hex(gk.serverPub))
        assertArrayEquals(gk.serverPub, key)
        assertThrows(ForgedResponseException::class.java) { c.fetchServerKey("00".repeat(32)) }
        gk.reply = { _, path, body ->
            assertEquals("/device/v1/enroll", path)
            val o = JSONObject(String(body!!))
            assertEquals("phone", o.getString("name"))
            assertArrayEquals(signer.publicKeyDer, Base64.getDecoder().decode(o.getString("public_key")))
            assertEquals("https://push.example.com/up", o.getJSONObject("push").getString("endpoint"))
            200 to JSONObject().put("device", "phone").put("server_key", Base64.getEncoder().encodeToString(gk.serverPub)).toString()
        }
        val returned = c.enroll("ab".repeat(32), key, PushKeys("https://push.example.com/up", "p", "a"))
        assertArrayEquals(gk.serverPub, Base64.getDecoder().decode(returned))
    }

    @Test
    fun queueAndRelay() {
        val c = Client(origin, "phone", signer, gk.serverPub, gk)
        gk.reply = { _, path, _ ->
            assertEquals("/device/v1/queue?wait=45&seen=" + "a".repeat(32), path)
            200 to """{"version":"${"b".repeat(32)}","browser_logins":[{"id":"0123456789ab","kind":"browser_login","tool":"kubectl-oidc_login","origin_host":"login.example.com","login_url":"https://login.example.com/auth?x=1","relay":true,"callback_port":18000,"callback_path":"/","state":"st","expires_at":"2026-12-16T10:00:00.5+01:00"}]}"""
        }
        val q = c.queue(45, "a".repeat(32))
        assertEquals("b".repeat(32), q.version)
        assertEquals(18000, q.items[0].callbackPort)
        assertEquals("st", q.items[0].state)
        gk.reply = { _, path, body ->
            assertEquals("/device/v1/relay/0123456789ab", path)
            assertEquals("http://localhost:18000/?code=c&state=st", JSONObject(String(body!!)).getString("callback_url"))
            200 to """{"status":200}"""
        }
        assertEquals(200, c.relay("0123456789ab", "http://localhost:18000/?code=c&state=st"))
        gk.reply = { _, _, _ -> 410 to """{"error":"the login is no longer waiting, start it again"}""" }
        val e = assertThrows(ApiException::class.java) { c.relay("0123456789ab", "http://localhost:18000/?code=c&state=st") }
        assertEquals(410, e.status)
    }

    @Test
    fun loginOpenedIsReported() {
        val c = Client(origin, "phone", signer, gk.serverPub, gk)
        var called = 0
        gk.reply = { method, path, body ->
            called++
            assertEquals("POST", method)
            assertEquals("/device/v1/login/0123456789ab/opened", path)
            assertEquals(0, JSONObject(String(body!!)).length())
            200 to """{"status":"opened"}"""
        }
        c.loginOpened("0123456789ab")
        assertEquals(1, called)
        assertThrows(IllegalArgumentException::class.java) { c.loginOpened("../x") }
    }

    @Test
    fun forgedOrUnsignedAnswersAreRefused() {
        val c = Client(origin, "phone", signer, gk.serverPub, gk)
        gk.reply = { _, _, _ -> 200 to """{"version":"${"b".repeat(32)}","browser_logins":[]}""" }
        gk.tamper = true
        assertThrows(ForgedResponseException::class.java) { c.queue() }
        gk.tamper = false
        gk.unsigned = true
        assertThrows(ForgedResponseException::class.java) { c.queue() }
        gk.reply = { _, _, _ -> 401 to """{"error":"unauthorized"}""" }
        val e = assertThrows(ApiException::class.java) { c.queue() }
        assertEquals(401, e.status)
        val other = Client(origin, "phone", signer, ByteArray(32) { 7 }, gk.also { it.unsigned = false; it.reply = { _, _, _ -> 200 to "{}" } })
        assertThrows(ForgedResponseException::class.java) { other.queue() }
    }

    @Test
    fun connectOverrideSendsTheOriginHost() {
        val c = Client(origin, "phone", signer, gk.serverPub, gk, connect = "http://127.0.0.1:18788")
        gk.reply = { _, _, _ -> 200 to """{"version":"${"b".repeat(32)}","browser_logins":[]}""" }
        c.queue()
        assertEquals("gate.example.com", gk.lastHeaders["Host"])
        assertTrue(gk.lastUrl.startsWith("http://127.0.0.1:18788/device/v1/queue"))
    }

    @Test
    fun cancelEndsABlockedLongPoll() {
        java.net.ServerSocket(0, 1, java.net.InetAddress.getByName("127.0.0.1")).use { srv ->
            val t = HttpTransport()
            val failed = java.util.concurrent.CompletableFuture<Throwable?>()
            Thread {
                failed.complete(runCatching { t.execute("GET", "http://127.0.0.1:${srv.localPort}/", emptyMap(), null) }.exceptionOrNull())
            }.start()
            srv.accept().use {
                Thread.sleep(200)
                t.cancel()
                assertTrue(failed.get(5, java.util.concurrent.TimeUnit.SECONDS) != null)
            }
            assertThrows(java.io.InterruptedIOException::class.java) { t.execute("GET", "http://127.0.0.1:${srv.localPort}/", emptyMap(), null) }
        }
    }

    @Test
    fun typedCodeIsTheSamePayloadAsTheQrCode() {
        val json = """{"v":1,"origin":"https://gate.example.com","name":"phone","token":"${"ab".repeat(32)}","server_key_sha256":"e448619d${"0".repeat(50)}94e2eb"}"""
        val code = "gk1:" + Base64.getUrlEncoder().withoutPadding().encodeToString(json.toByteArray())
        assertEquals(EnrollPayload.parse(json), EnrollPayload.parse(code))
        assertEquals(EnrollPayload.parse(json), EnrollPayload.parse("  $code\n"))
        assertEquals("e448619d…94e2eb", EnrollPayload.parse(code).serverKeyShort)
        for (bad in listOf("gk1:", "gk1:!!!", "gk2:" + code.removePrefix("gk1:"), "gk1:" + Base64.getUrlEncoder().withoutPadding().encodeToString("""{"v":1}""".toByteArray()))) {
            assertThrows(bad, Exception::class.java) { EnrollPayload.parse(bad) }
        }
        val cut = "gk1:" + Base64.getUrlEncoder().withoutPadding().encodeToString(json.dropLast(3).toByteArray())
        for (bad in listOf(cut, json.dropLast(3), json.replace("\"v\":1", "\"v\":\"${"ab".repeat(32)}\""))) {
            val e = assertThrows(bad, IllegalArgumentException::class.java) { EnrollPayload.parse(bad) }
            assertFalse(e.message ?: "", (e.message ?: "").contains("abab"))
        }
    }

    @Test
    fun enrollPayloadValidation() {
        val ok = """{"v":1,"origin":"https://gate.example.com","name":"phone","token":"${"ab".repeat(32)}","server_key_sha256":"${"cd".repeat(32)}"}"""
        assertEquals("phone", EnrollPayload.parse(ok).name)
        for (bad in listOf(
            ok.replace("https://", "http://"),
            ok.replace("\"phone\"", "\"Phone\""),
            ok.replace("\"v\":1", "\"v\":2"),
            ok.replace("ab".repeat(32), "ab"),
            ok.replace("https://gate.example.com", "https://gate.example.com/path"),
            "not json",
        )) {
            assertThrows(Exception::class.java) { EnrollPayload.parse(bad) }
        }
    }
}
