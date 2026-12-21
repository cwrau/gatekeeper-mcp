package de.cwrau.gatekeeper.api

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class QueueTest {
    private fun item(id: String, kind: String, relay: Boolean) =
        QueueItem(id, kind, "kubelogin", "login.example.com", "https://login.example.com/auth", relay, 18000, "/", "st", "2026-12-21T10:10:00Z")

    private fun action(id: String, kind: String) = ActionItem(id, kind, "needs the user", "2026-12-21T10:10:00Z")

    private fun shown(items: List<QueueItem>, vararg actions: ActionItem) =
        Queue("v", items, actions = actions.toList()).shownActions.map { it.id }

    private fun pin(state: String) = PinItem("eeeeeeeeeeee", "2026-12-21T10:00:00Z", "2026-12-21T10:10:00Z", "example", state)

    @Test
    fun aLoginIsShownOnce() {
        for ((kind, relay) in listOf("browser_login" to true, "browser_login" to false, "device_code" to false)) {
            assertEquals("$kind $relay", emptyList<String>(), shown(listOf(item("aaaaaaaaaaaa", kind, relay)), action("aaaaaaaaaaaa", kind)))
        }
    }

    @Test
    fun aLoginWithoutItsOwnItemKeepsItsAction() {
        for (kind in listOf("browser_login", "device_code")) {
            assertEquals(listOf("aaaaaaaaaaaa"), shown(emptyList(), action("aaaaaaaaaaaa", kind)))
            assertEquals(listOf("aaaaaaaaaaaa"), shown(listOf(item("bbbbbbbbbbbb", kind, true)), action("aaaaaaaaaaaa", kind)))
        }
    }

    @Test
    fun signingAndPinActionsAreNeverShown() {
        assertEquals(emptyList<String>(), shown(emptyList(), action("aaaaaaaaaaaa", "phone_sign"), action("bbbbbbbbbbbb", "pin_unlock")))
    }

    @Test
    fun actionsWithoutAnEntryOfTheirOwnStay() {
        val kinds = listOf("oauth_login", "oauth_client_doc", "card_missing", "pin_needed")
        assertEquals(kinds, Queue("v", emptyList(), actions = kinds.map { action("aaaaaaaaaaaa", it) }).shownActions.map { it.kind })
    }

    @Test
    fun nothingWaitsWhenNoEntryIsShown() {
        val hidden = listOf(action("bbbbbbbbbbbb", "pin_unlock"))
        assertTrue(Queue("v", emptyList()).nothingWaiting)
        assertTrue(Queue("v", emptyList(), actions = hidden, pinUnlocks = listOf(pin("delivered"))).nothingWaiting)
        assertFalse(Queue("v", emptyList(), actions = hidden, pinUnlocks = listOf(pin(PinUnlock.STATE_WAITING))).nothingWaiting)
        assertFalse(Queue("v", emptyList(), actions = listOf(action("bbbbbbbbbbbb", "card_missing"))).nothingWaiting)
        assertFalse(Queue("v", listOf(item("aaaaaaaaaaaa", "device_code", false))).nothingWaiting)
    }

    @Test
    fun otherActionsStayInOrder() {
        val shown = shown(
            listOf(item("aaaaaaaaaaaa", "browser_login", true)),
            action("cccccccccccc", "oauth_login"),
            action("aaaaaaaaaaaa", "browser_login"),
            action("dddddddddddd", "card_missing"),
        )
        assertEquals(listOf("cccccccccccc", "dddddddddddd"), shown)
    }
}
