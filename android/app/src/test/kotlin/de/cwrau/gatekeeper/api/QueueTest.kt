package de.cwrau.gatekeeper.api

import org.junit.Assert.assertEquals
import org.junit.Test

class QueueTest {
    private fun item(id: String, kind: String, relay: Boolean) =
        QueueItem(id, kind, "kubelogin", "login.example.com", "https://login.example.com/auth", relay, 18000, "/", "st", "2026-12-21T10:10:00Z")

    private fun action(id: String, kind: String) = ActionItem(id, kind, "needs the user", "2026-12-21T10:10:00Z")

    private fun shown(items: List<QueueItem>, vararg actions: ActionItem) =
        Queue("v", items, actions = actions.toList()).shownActions.map { it.id }

    @Test
    fun aRelayedLoginIsShownOnce() {
        assertEquals(emptyList<String>(), shown(listOf(item("aaaaaaaaaaaa", "browser_login", true)), action("aaaaaaaaaaaa", "browser_login")))
    }

    @Test
    fun aLoginWithoutItsOwnRelayItemKeepsItsAction() {
        val login = action("aaaaaaaaaaaa", "browser_login")
        assertEquals(listOf("aaaaaaaaaaaa"), shown(emptyList(), login))
        assertEquals(listOf("aaaaaaaaaaaa"), shown(listOf(item("bbbbbbbbbbbb", "browser_login", true)), login))
        assertEquals(listOf("aaaaaaaaaaaa"), shown(listOf(item("aaaaaaaaaaaa", "browser_login", false)), login))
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
