package de.cwrau.gatekeeper.api

import com.google.crypto.tink.HybridDecrypt
import com.google.crypto.tink.InsecureSecretKeyAccess
import com.google.crypto.tink.KeysetHandle
import com.google.crypto.tink.RegistryConfiguration
import com.google.crypto.tink.hybrid.HpkePrivateKey
import com.google.crypto.tink.hybrid.HpkePublicKey
import com.google.crypto.tink.util.Bytes
import com.google.crypto.tink.util.SecretBytes
import de.cwrau.gatekeeper.sign.SignView
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test
import java.security.GeneralSecurityException
import java.util.Base64

class PinUnlockTest {
    private val sk = PinUnlock.unhex("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20")
    private val pk = PinUnlock.unhex("07a37cbc142093c8b755dc1b10e86cb426374ad16aa853ed0bdfc0b2b86d1c7c")
    private val goInfo = "676174656b65657065722070696e207631000c303132333435363738396162002044323736303030313234303130333034303030363132333435363738303030300028333631374535374141344237434433363337413933444344383045433939413746394231424246370020abababababababababababababababababababababababababababababababab000570686f6e650014323032362d31322d31375432323a31353a32395a"
    private val goEnc = "0b0cffd8c906a29d9c02edbfa786fcf6b3053904afdb957cde973331161c786e"
    private val goCT = "60067a750b1f1ead42f0a10dffbc6cb8cd452f0baa806bd281a2f5192c829b24398c4ad12a1c9d9e6b95891822dcee9bee814761486aea4fd95450c3e3420b73772e3908c245651f8bce2bed14d963451d9aba6292df3056f878960a94e78b83339e799ef8745de88b4fc80ba840e3b13d239ce18d51176334bf90065fbc0a9ebd82a1786d838f13cd85416ecb7d8aac"
    private val content = ByteArray(32) { 0xAB.toByte() }

    private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }

    private fun decrypt(enc: ByteArray, ct: ByteArray, info: ByteArray): ByteArray {
        val pub = HpkePublicKey.create(PinUnlock.hpkeParameters, Bytes.copyFrom(pk), null)
        val priv = HpkePrivateKey.create(pub, SecretBytes.copyFrom(sk, InsecureSecretKeyAccess.get()))
        val d = KeysetHandle.newBuilder().addEntry(KeysetHandle.importKey(priv).withRandomId().makePrimary()).build()
            .getPrimitive(RegistryConfiguration.get(), HybridDecrypt::class.java)
        return d.decrypt(enc + ct, info)
    }

    private fun info(device: String = "phone", expires: String = "2026-12-17T23:15:29+01:00") =
        PinUnlock.info("0123456789ab", "D2760001240103040006123456780000", "3617E57AA4B7CD3637A93DCD80EC99A7F9B1BBF7", content, device, expires)

    @Test
    fun infoMatchesGatekeeper() {
        assertEquals(goInfo, hex(info()))
        assertEquals(goInfo, hex(info(expires = "2026-12-17T22:15:29Z")))
        assertThrows(IllegalArgumentException::class.java) { info(expires = "2026-12-17T22:15:29.5Z") }
    }

    @Test
    fun opensGatekeeperVector() {
        val padded = decrypt(PinUnlock.unhex(goEnc), PinUnlock.unhex(goCT), info())
        val pin = "pä\$wörd€".toByteArray(Charsets.UTF_8)
        assertArrayEquals(PinUnlock.pad("pä\$wörd€".toCharArray()), padded)
        assertArrayEquals(pin, padded.copyOf(pin.size))
    }

    @Test
    fun sealRoundTripsAndBindsTheInfo() {
        val padded = PinUnlock.pad("123456".toCharArray())
        val s = PinUnlock.seal(pk, padded.copyOf(), info())
        assertEquals(32, s.enc.size)
        assertEquals(PinUnlock.PAD_LEN + 16, s.ciphertext.size)
        assertArrayEquals(padded, decrypt(s.enc, s.ciphertext, info()))
        assertThrows(GeneralSecurityException::class.java) { decrypt(s.enc, s.ciphertext, info(device = "tablet")) }
        assertThrows(GeneralSecurityException::class.java) { decrypt(s.enc, s.ciphertext, info(expires = "2026-12-17T22:15:30Z")) }
    }

    @Test
    fun padRejectsBadPins() {
        assertThrows(IllegalArgumentException::class.java) { PinUnlock.pad(CharArray(0)) }
        assertThrows(IllegalArgumentException::class.java) { PinUnlock.pad("a\u0000b".toCharArray()) }
        assertThrows(IllegalArgumentException::class.java) { PinUnlock.pad(CharArray(128) { 'x' }) }
        assertThrows(IllegalArgumentException::class.java) { PinUnlock.pad(charArrayOf('\uD800')) }
        assertEquals(PinUnlock.PAD_LEN, PinUnlock.pad(CharArray(127) { 'x' }).size)
    }

    private fun viewJson(payload: String = "tree ${"a".repeat(40)}\nauthor A <a@example.com> 1 +0000\ncommitter A <a@example.com> 1 +0000\n\nmsg\n"): JSONObject {
        val entry = JSONObject().put("tree", "a".repeat(40)).put("parents", JSONArray()).put("author", "A <a@example.com> 1 +0000").put("message", "msg\n")
        return JSONObject()
            .put("id", "0123456789ab").put("created_at", "2026-12-17T22:10:29Z").put("expires_at", "2026-12-17T22:15:29Z")
            .put("repo", "example/repo").put("serial", "12345678").put("fingerprint", "3617E57AA4B7CD3637A93DCD80EC99A7F9B1BBF7")
            .put("tries_left", 3).put("start", 0).put("entries", JSONArray().put(entry))
            .put("payload", Base64.getEncoder().encodeToString(payload.toByteArray())).put("content_sha256", "ab".repeat(32))
            .put("state", "waiting")
    }

    @Test
    fun parsesViewAndChecksThePayload() {
        val v = PinView.parse(viewJson())
        assertEquals("12345678", v.serial)
        assertNull(v.triesAfter)
        assertNull(v.problem())
        assertNotNull(PinView.parse(viewJson(payload = "tree ${"b".repeat(40)}\nauthor A <a@example.com> 1 +0000\ncommitter A <a@example.com> 1 +0000\n\nmsg\n")).problem())
        assertNotNull(PinView.parse(viewJson(payload = "garbage")).problem())
        assertThrows(IllegalArgumentException::class.java) { PinView.parse(viewJson().put("fingerprint", "3617")) }
        assertThrows(IllegalArgumentException::class.java) { PinView.parse(viewJson().put("serial", "12 34")) }
        assertThrows(IllegalArgumentException::class.java) { PinView.parse(viewJson().put("content_sha256", "ab")) }
        assertEquals(2, PinView.parse(viewJson().put("tries_after", 2)).triesAfter)
        assertNull(v.pinUsed)
        assertEquals(false, PinView.parse(viewJson().put("pin_used", false)).pinUsed)
    }

    private fun tagViewJson(payload: String): JSONObject {
        val obj = "1".repeat(40)
        val entry = JSONObject().put("tree", "").put("parents", JSONArray()).put("author", "T <t@example.com> 1 +0000").put("message", "release\n")
            .put("kind", "tag").put("object", obj).put("object_type", "commit").put("tag", "v1.0")
        return viewJson(payload).put("entries", JSONArray().put(entry))
    }

    @Test
    fun checksATagPayload() {
        val obj = "1".repeat(40)
        val good = "object $obj\ntype commit\ntag v1.0\ntagger T <t@example.com> 1 +0000\n\nrelease\n"
        assertNull(PinView.parse(tagViewJson(good)).problem())
        assertNotNull(PinView.parse(tagViewJson(good.replace("v1.0", "v2.0"))).problem())
        assertNotNull(PinView.parse(tagViewJson("tree $obj\nauthor A <a@example.com> 1 +0000\ncommitter A <a@example.com> 1 +0000\n\nrelease\n")).problem())
        assertNotNull(PinView.parse(viewJson(good)).problem())
    }

    private fun sshJson(): JSONObject = JSONObject()
        .put("id", "0123456789ab").put("kind", "ssh").put("created_at", "2026-12-17T22:10:29Z").put("expires_at", "2026-12-17T22:15:29Z")
        .put("serial", "12345678").put("fingerprint", "SHA256:uNiVztksCsDhcc0u9e8BrWXR5CjHGl7jd5vHAzgKwcE")
        .put("tries_left", 3).put("start", 0).put("entries", JSONArray()).put("payload", "").put("content_sha256", "ab".repeat(32))
        .put("state", "waiting")
        .put(
            "ssh",
            JSONObject().put("user", "git").put("host", "git.example.com").put("host_key", "SHA256:host")
                .put("key", "SHA256:uNiVztksCsDhcc0u9e8BrWXR5CjHGl7jd5vHAzgKwcE").put("caller", "tunnel.service"),
        )

    @Test
    fun parsesAnSshLogin() {
        val v = PinView.parse(sshJson())
        assertEquals(SshLogin("git", "git.example.com", "SHA256:host", "SHA256:uNiVztksCsDhcc0u9e8BrWXR5CjHGl7jd5vHAzgKwcE", "tunnel.service"), v.ssh)
        assertNull(v.problem())
        assertNull(PinView.parse(viewJson().put("kind", "commit")).ssh)
    }

    @Test
    fun namesTheAgentSession() {
        val s = JSONObject().put("id", "0f826efecdbc4eb4").put("title", "Fix the build")
        assertEquals("Fix the build", PinView.parse(viewJson().put("aoe_session", s)).aoe?.name)
        assertEquals("Fix the build", PinView.parse(sshJson().put("aoe_session", s)).aoe?.name)
        assertNull(PinView.parse(sshJson()).aoe)
    }

    @Test
    fun namesTheCard() {
        assertEquals("work card", PinView.parse(viewJson().put("card_name", "work card")).cardName)
        assertEquals("", PinView.parse(sshJson()).cardName)
        val sign = JSONObject()
            .put("id", "0123456789ab").put("expires_at", "2026-12-17T22:15:29Z").put("signed_at", 1).put("keys", JSONArray())
            .put("start", 0).put("entries", JSONArray()).put("accepted", false).put("signed", 0)
        assertEquals(emptyMap<String, String>(), SignView.parse(sign).cardNames)
        assertEquals(mapOf("12345678" to "work card"), SignView.parse(sign.put("card_names", JSONObject().put("12345678", "work card"))).cardNames)
    }

    @Test
    fun refusesAnInconsistentSshLogin() {
        assertThrows(IllegalArgumentException::class.java) { PinView.parse(sshJson().put("kind", "other")) }
        assertThrows(IllegalArgumentException::class.java) { PinView.parse(sshJson().put("kind", "commit")) }
        assertThrows(IllegalArgumentException::class.java) { PinView.parse(sshJson().put("fingerprint", "SHA256:uNiVztksCsDhcc0u9e8BrWXR5CjHGl7jd5vHAzgKwcF")) }
        assertThrows(IllegalArgumentException::class.java) { PinView.parse(sshJson().put("fingerprint", "3617E57AA4B7CD3637A93DCD80EC99A7F9B1BBF7")) }
        assertThrows(org.json.JSONException::class.java) { PinView.parse(sshJson().apply { remove("ssh") }) }
        val withCommit = PinView.parse(sshJson().put("payload", Base64.getEncoder().encodeToString("tree x".toByteArray())))
        assertNotNull(withCommit.problem())
    }

    @Test
    fun parsesSshQueueItems() {
        val items = PinUnlock.parseItems(
            JSONArray()
                .put(JSONObject().put("id", "0123456789ab").put("kind", "ssh").put("target", "git@git.example.com").put("created_at", "c").put("expires_at", "e").put("state", "waiting"))
                .put(JSONObject().put("id", "0123456789ac").put("created_at", "c").put("expires_at", "e").put("repo", "example/repo").put("state", "waiting")),
        )
        assertEquals(listOf("git@git.example.com", "example/repo"), items.map { it.label })
        assertEquals(listOf(true, false), items.map { it.ssh })
    }

    @Test
    fun parsesQueueFields() {
        val q = Client.parseQueue(
            JSONObject().put("version", "v").put("browser_logins", JSONArray())
                .put("pin_unlocks", JSONArray().put(JSONObject().put("id", "0123456789ab").put("created_at", "c").put("expires_at", "e").put("state", "waiting")).put(JSONObject().put("id", "BAD").put("created_at", "c").put("expires_at", "e").put("state", "waiting")))
                .put("pin_key", Base64.getEncoder().encodeToString(pk)),
        )
        assertEquals(listOf("0123456789ab"), q.pinUnlocks.map { it.id })
        assertArrayEquals(pk, q.pinKey)
        assertNull(PinUnlock.parseKey(Base64.getEncoder().encodeToString(ByteArray(31))))
        assertNull(PinUnlock.parseKey("!!"))
        assertNull(Client.parseQueue(JSONObject().put("version", "v").put("browser_logins", JSONArray())).pinKey)
    }

    private fun terminalJson(): JSONObject = JSONObject()
        .put("id", "0123456789ab").put("kind", "terminal").put("created_at", "2026-12-23T10:00:00Z").put("expires_at", "2026-12-23T10:05:00Z")
        .put("repo", "/home/u/example").put("serial", "12345678").put("fingerprint", "").put("tries_left", 3).put("start", 0)
        .put("entries", JSONArray()).put("payload", "").put("content_sha256", "ab".repeat(32)).put("state", "waiting")
        .put("terminal", JSONObject().put("program", "git").put("command", "git commit").put("directory", "/home/u/example").put("caller", "app.scope"))

    @Test
    fun aTerminalRequestShowsTheCommandAndCarriesNothingElse() {
        val v = PinView.parse(terminalJson())
        assertEquals(TerminalPrompt("git", "git commit", "/home/u/example", "app.scope"), v.terminal)
        assertNull(v.ssh)
        assertNull(v.problem())
        assertEquals(false, v.canRemember)
        assertEquals(false, v.mayKeep)
        val able = PinView.parse(terminalJson().put("can_verify", true))
        assertEquals(true, able.canRemember)
        assertEquals(false, able.mayKeep)
        assertEquals(true, PinView.parse(terminalJson().put("pin_verified", true)).mayKeep)
        assertEquals(true, PinView.parse(viewJson()).let { it.canRemember && it.mayKeep })
        assertThrows(IllegalArgumentException::class.java) { PinView.parse(terminalJson().put("fingerprint", "3617E57AA4B7CD3637A93DCD80EC99A7F9B1BBF7")) }
        assertThrows(org.json.JSONException::class.java) { PinView.parse(terminalJson().apply { remove("terminal") }) }
        assertNotNull(PinView.parse(terminalJson().put("payload", Base64.getEncoder().encodeToString("tree x".toByteArray()))).problem())
    }

    @Test
    fun aTerminalRequestIsListedByItsProgram() {
        val items = PinUnlock.parseItems(
            JSONArray().put(
                JSONObject().put("id", "0123456789ab").put("kind", "terminal").put("target", "git").put("created_at", "c")
                    .put("expires_at", "e").put("repo", "/home/u/example").put("state", "waiting"),
            ),
        )
        assertEquals("git in /home/u/example", items.single().label)
    }
}

