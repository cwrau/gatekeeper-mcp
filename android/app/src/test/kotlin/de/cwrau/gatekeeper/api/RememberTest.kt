package de.cwrau.gatekeeper.api

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class RememberTest {
    private val device = SoftSigner()
    private val confirm = SoftSigner()
    private val origin = "https://gate.example.com"
    private val hash = "ab".repeat(32)
    private val offerHash = "cd".repeat(32)

    private val queueJson = """
        {"version":"${"b".repeat(32)}","browser_logins":[],
         "approvals":[{"id":"0123456789ab","tool":"git_push","session":"s1","tier":2,
           "requested_at":"2026-12-18T10:00:00Z","expires_at":"2026-12-18T10:10:00Z","facts":[],"hash":"$hash",
           "remember":{"allow":true,"hash":"$offerHash",
             "args":[{"name":"branch","value":"feat/x"}],
             "groups":[
               {"id":"who","title":"Who","default":"session","options":[{"id":"session","label":"this session"},{"id":"sandboxed","label":"every sandbox","broad":true}]},
               {"id":"then","title":"Then","default":"notify","options":[{"id":"notify","label":"tell me"},{"id":"silent","label":"silent"}]}]}}]}
    """.trimIndent()

    private fun item() = Client.parseQueue(JSONObject(queueJson)).approvals.single()

    @Test
    fun parsesTheOffer() {
        val o = item().remember!!
        assertEquals(offerHash, o.hash)
        assertTrue(o.allow)
        assertEquals(listOf("who", "then"), o.groups.map { it.id })
        assertTrue(o.groups[0].options[1].broad)
        assertEquals(OfferArg("branch", "feat/x"), o.args.single())
        val old = JSONObject(queueJson).apply { getJSONArray("approvals").getJSONObject(0).remove("remember") }
        assertNull(Client.parseQueue(old).approvals.single().remember)
        assertThrows(IllegalArgumentException::class.java) { Client.parseQueue(JSONObject(queueJson.replace(offerHash, "zz"))) }
    }

    @Test
    fun theChoiceStartsAtTheOfferedDefaults() {
        val o = item().remember!!
        val allow = o.defaults(true)
        assertEquals(mapOf("who" to "session", "then" to "notify"), allow)
        assertEquals(mapOf("who" to "session"), o.defaults(false))
        val json = Choice(true, allow, fix = listOf("branch")).toJson()
        assertEquals("allow", json.getString("effect"))
        assertEquals("session", json.getString("who"))
        assertEquals("branch", json.getJSONArray("fix").getString(0))
        assertFalse(json.has("date"))
        assertFalse(json.has("reason"))
        val deny = Choice(false, mapOf("who" to "session", "then" to "notify"), reason = "no").toJson()
        assertEquals("deny", deny.getString("effect"))
        assertFalse(deny.has("then"))
        assertEquals("no", deny.getString("reason"))
    }

    @Test
    fun previewsAndDecidesWithARule() {
        val gk = FakeGatekeeper("phone", device)
        val c = Client(origin, "phone", device, gk.serverPub, gk)
        val choice = Choice(true, item().remember!!.defaults(true))
        gk.reply = { method, path, body ->
            assertEquals("POST", method)
            assertEquals("/device/v1/approvals/0123456789ab/preview", path)
            val o = JSONObject(String(body!!))
            assertEquals(offerHash, o.getString("offer"))
            assertEquals("session", o.getJSONObject("choice").getString("who"))
            200 to """{"text":"Allow without asking: x","broad":true}"""
        }
        assertEquals(Preview("Allow without asking: x", true), c.preview(item(), choice))
        val gk2 = FakeGatekeeper("phone", confirm)
        val c2 = Client(origin, "phone", device, gk2.serverPub, gk2)
        gk2.reply = { _, path, body ->
            assertEquals("/device/v1/approvals/0123456789ab/approve", path)
            val o = JSONObject(String(body!!))
            assertEquals(hash, o.getString("hash"))
            val r = o.getJSONObject("remember")
            assertEquals(offerHash, r.getString("offer"))
            assertEquals("allow", r.getJSONObject("choice").getString("effect"))
            200 to """{"status":"approved"}"""
        }
        assertEquals("approved", c2.decide(item(), true, "", confirm, choice))
        assertThrows(IllegalArgumentException::class.java) { c2.decide(item(), false, "", confirm, choice) }
    }

    @Test
    fun listsAndDeletesRules() {
        val gk = FakeGatekeeper("phone", device)
        val c = Client(origin, "phone", device, gk.serverPub, gk)
        gk.reply = { method, path, _ ->
            assertEquals("GET", method)
            assertEquals("/device/v1/rules", path)
            200 to """{"rules":[{"id":"aaaaaaaaaaaa","text":"Refuse: x","effect":"deny","created_at":"2026-12-18T10:00:00Z","uses":3,"inactive":"expired"}]}"""
        }
        val r = c.rules().single()
        assertEquals("Refuse: x", r.text)
        assertEquals(3L, r.uses)
        assertEquals("expired", r.inactive)
        assertEquals("", r.expiresAt)
        assertThrows(IllegalArgumentException::class.java) { c.deleteRule("../x", confirm) }
        val gk2 = FakeGatekeeper("phone", confirm)
        val c2 = Client(origin, "phone", device, gk2.serverPub, gk2)
        gk2.reply = { _, path, _ ->
            assertEquals("/device/v1/rules/aaaaaaaaaaaa/delete", path)
            200 to """{"status":"deleted"}"""
        }
        c2.deleteRule("aaaaaaaaaaaa", confirm)
    }

    @Test
    fun aDenyReasonIsSentOnce() {
        val gk = FakeGatekeeper("phone", confirm)
        val c = Client(origin, "phone", device, gk.serverPub, gk)
        gk.reply = { _, _, body ->
            val o = JSONObject(String(body!!))
            assertFalse(o.has("reason"))
            assertEquals("not now", o.getJSONObject("remember").getJSONObject("choice").getString("reason"))
            200 to """{"status":"denied"}"""
        }
        val choice = Choice(false, item().remember!!.defaults(false), reason = "not now")
        assertEquals("denied", c.decide(item(), false, "not now", confirm, choice))
    }

}
