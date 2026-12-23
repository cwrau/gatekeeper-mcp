package de.cwrau.gatekeeper.api

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class LoginsTest {
    private val device = SoftSigner()
    private val confirm = SoftSigner()
    private val origin = "https://gate.example.com"
    private val id = "ab".repeat(16)
    private val listJson = """
        {"logins":[{"id":"$id","name":"docs","server":"https://mcp.example.com/mcp","login_server":"https://login.example.com",
          "scope":"a1 a2  a3","requested_scope":"read","refreshable":true,"expires_at":"2026-12-23T10:00:00Z","updated_at":"2026-12-22T10:00:00Z"},
          {"id":"${"cd".repeat(16)}","name":"x","server":"https://x.example.com","login_server":"https://login.example.com",
          "scope":"","requested_scope":"","refreshable":false,"updated_at":"2026-12-22T10:00:00Z"}]}
    """.trimIndent()

    @Test
    fun listsLoginsWithTheDeviceKey() {
        val gk = FakeGatekeeper("phone", device)
        gk.reply = { method, path, _ ->
            assertEquals("GET", method)
            assertEquals("/device/v1/oauth", path)
            200 to listJson
        }
        val (first, second) = Client(origin, "phone", device, gk.serverPub, gk).logins()
        assertEquals("docs", first.name)
        assertEquals("https://mcp.example.com/mcp", first.server)
        assertEquals("https://login.example.com", first.loginServer)
        assertEquals(listOf("a1", "a2", "a3"), first.granted)
        assertEquals(listOf("read"), first.requested)
        assertTrue(first.refreshable)
        assertEquals("2026-12-23T10:00:00Z", first.expiresAt)
        assertEquals(emptyList<String>(), second.granted)
        assertEquals("", second.expiresAt)
    }

    @Test
    fun aNewLoginIsSignedByTheConfirmKey() {
        val gk = FakeGatekeeper("phone", confirm)
        val c = Client(origin, "phone", device, gk.serverPub, gk)
        gk.reply = { method, path, body ->
            assertEquals("POST", method)
            assertEquals("/device/v1/oauth/$id/login", path)
            assertEquals(0, JSONObject(String(body!!)).length())
            200 to """{"action_id":"0123456789ab"}"""
        }
        assertEquals("0123456789ab", c.loginAgain(id, confirm))
        gk.reply = { _, _, _ -> 200 to """{"action_id":"../evil"}""" }
        assertThrows(IllegalArgumentException::class.java) { c.loginAgain(id, confirm) }
        assertThrows(IllegalArgumentException::class.java) { c.loginAgain("../x", confirm) }
    }

    @Test
    fun refusesBadIdsInTheList() {
        assertThrows(IllegalArgumentException::class.java) { Logins.parse(JSONObject(listJson.replace(id, "../x"))) }
    }

    @Test
    fun longPermissionListsAreShortened() {
        assertEquals("a b", Logins.shorten(listOf("a", "b"), 3))
        assertEquals("a b c …", Logins.shorten(listOf("a", "b", "c", "d", "e"), 3))
        assertEquals("a b c", Logins.shorten(listOf("a", "b", "c"), 3))
    }
}
