package uk.devops.opsdesk

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PhoneMoreTest {
    @Test
    fun notificationActionsAreAllowlisted() {
        assertTrue(PhoneMoreLogic.isAllowedNotificationAction(PhoneMoreLogic.ACTION_MUTE_HOUR))
        assertTrue(PhoneMoreLogic.isAllowedNotificationAction(PhoneMoreLogic.ACTION_MUTE_TOMORROW))
        assertTrue(PhoneMoreLogic.isAllowedNotificationAction(PhoneMoreLogic.ACTION_UNMUTE))
        assertFalse(PhoneMoreLogic.isAllowedNotificationAction("uk.devops.opsdesk.DELETE_ALL"))
        assertFalse(PhoneMoreLogic.isAllowedNotificationAction(null))
    }

    @Test
    fun diagnosticsHideSecretsAndControlCharacters() {
        val text = PhoneMoreLogic.diagnostics(
            version = "1.2.3",
            model = "Pixel\n9",
            android = 36,
            address = "https://opsdesk.example:8090",
            certificatePinned = true,
            vpnClient = "pixel",
            vpnWanted = true,
            vpnOn = true,
            answered = true,
            alwaysOn = true,
            lockdown = false,
            updateAvailable = null,
            notificationsGranted = true,
        )
        assertTrue(text.contains("OpsDesk VPN 1.2.3"))
        assertTrue(text.contains("Certificate: pinned"))
        assertTrue(text.contains("VPN server answered: true"))
        assertEquals(13, text.lines().size)
        assertTrue(text.contains("Phone: Pixel 9"))
        assertFalse(text.contains("\u0000"))
        assertTrue(PhoneMoreLogic.safeDiagnosticText("Cookie=secret\r\nPrivateKey = TOPSECRET token=abc").contains("[hidden]"))
        assertFalse(PhoneMoreLogic.safeDiagnosticText("Cookie=secret\r\nPrivateKey = TOPSECRET token=abc").contains("TOPSECRET"))
    }

    @Test
    fun accountUserIsShownOnlyWhenSignedIn() {
        assertEquals("alice", AccountLogic.userFrom("""{"ok":true,"result":{"user":"alice"}}"""))
        assertNull(AccountLogic.userFrom("""{"ok":true,"result":{"user":"internal"}}"""))
        assertNull(AccountLogic.userFrom("""{"ok":true,"result":{"user":""}}"""))
        assertNull(AccountLogic.userFrom("not json"))
    }
}
