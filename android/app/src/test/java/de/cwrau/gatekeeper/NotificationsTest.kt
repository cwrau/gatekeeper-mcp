package de.cwrau.gatekeeper

import org.junit.Assert.assertEquals
import org.junit.Test

class NotificationsTest {
    @Test
    fun deviceCodeLoginsAreNotCalledBrowserLogins() {
        assertEquals(R.string.device_login_title, Notifications.loginTitle("device_code"))
        assertEquals(R.string.login_title, Notifications.loginTitle("browser_login"))
    }
}
