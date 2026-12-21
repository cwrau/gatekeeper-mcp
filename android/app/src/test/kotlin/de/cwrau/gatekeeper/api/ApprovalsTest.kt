package de.cwrau.gatekeeper.api

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Test

class ApprovalsTest {
    private val device = SoftSigner()
    private val confirm = SoftSigner()
    private val gk = FakeGatekeeper("phone", confirm)
    private val origin = "https://gate.example.com"
    private val hash = "ab".repeat(32)

    private val queueJson = """
        {"version":"${"b".repeat(32)}","browser_logins":[],"signing":[],
         "approvals":[{"id":"0123456789ab","tool":"mcp:example__write","session":"s1","session_label":"work","rule":"writes","tier":2,
           "requested_at":"2026-12-18T10:00:00Z","expires_at":"2026-12-18T10:10:00Z",
           "facts":[{"key":"args","value":"{\"path\":\"a\"}"},{"key":"host","value":"laptop"}],"hash":"$hash"}],
         "actions":[{"id":"bbbbbbbbbbbb","kind":"oauth_login","summary":"log in to example","expires_at":"2026-12-18T10:10:00Z"}]}
    """.trimIndent()

    @Test
    fun parsesApprovalsAndActions() {
        val q = Client.parseQueue(JSONObject(queueJson))
        val a = q.approvals.single()
        assertEquals("0123456789ab", a.id)
        assertEquals("mcp:example__write", a.tool)
        assertEquals("work", a.sessionLabel)
        assertEquals(2, a.tier)
        assertEquals(listOf(Fact("args", "{\"path\":\"a\"}"), Fact("host", "laptop")), a.facts)
        assertEquals(hash, a.hash)
        assertEquals("log in to example", q.actions.single().summary)
        assertEquals("https://gate.example.com/act/bbbbbbbbbbbb", Approvals.actionUrl("$origin/", "bbbbbbbbbbbb"))
        val old = Client.parseQueue(JSONObject("""{"version":"x","browser_logins":[]}"""))
        assertEquals(emptyList<ApprovalItem>(), old.approvals)
    }

    @Test
    fun namesTheAgentSessionByItsTitle() {
        val plain = Client.parseQueue(JSONObject(queueJson)).approvals.single()
        assertEquals("work", plain.sessionName)
        val named = queueJson.replace("\"session_label\":\"work\"", "\"session_label\":\"aoe:0f826efecdbc4eb4\",\"aoe_session\":{\"id\":\"0f826efecdbc4eb4\",\"title\":\"Fix the build\",\"url\":\"https://aoe.example.com/session/0f826efecdbc4eb4\"}")
        val a = Client.parseQueue(JSONObject(named)).approvals.single()
        assertEquals("Fix the build", a.sessionName)
        assertEquals("https://aoe.example.com/session/0f826efecdbc4eb4", a.aoe?.url)
    }

    @Test
    fun refusesBadIds() {
        assertThrows(IllegalArgumentException::class.java) { Client.parseQueue(JSONObject(queueJson.replace("0123456789ab", "../x"))) }
        assertThrows(IllegalArgumentException::class.java) { Client.parseQueue(JSONObject(queueJson.replace(hash, "zz"))) }
        assertThrows(IllegalArgumentException::class.java) { Client.parseQueue(JSONObject(queueJson.replace("bbbbbbbbbbbb", "../act"))) }
        assertThrows(IllegalArgumentException::class.java) { Approvals.actionUrl(origin, "x/../y") }
    }

    @Test
    fun decisionsAreSignedByTheConfirmKeyAndCarryTheShownHash() {
        val c = Client(origin, "phone", device, gk.serverPub, gk)
        val a = Client.parseQueue(JSONObject(queueJson)).approvals.single()
        gk.reply = { method, path, body ->
            assertEquals("POST", method)
            assertEquals("/device/v1/approvals/0123456789ab/deny", path)
            val o = JSONObject(String(body!!))
            assertEquals(hash, o.getString("hash"))
            assertEquals("not now", o.getString("reason"))
            200 to """{"status":"denied"}"""
        }
        assertEquals("denied", c.decide(a, false, "not now", confirm))
        gk.reply = { _, path, body ->
            assertEquals("/device/v1/approvals/0123456789ab/approve", path)
            assertFalse(JSONObject(String(body!!)).has("reason"))
            200 to """{"status":"approved"}"""
        }
        assertEquals("approved", c.decide(a, true, "ignored", confirm))
    }
}
