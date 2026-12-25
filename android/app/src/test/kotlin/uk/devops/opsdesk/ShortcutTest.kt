package uk.devops.opsdesk

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ShortcutTest {
    @Test
    fun `true VPN state chooses connect or disconnect`() {
        assertEquals("Connect", ShortcutLogic.vpnLabel(PhoneVpn(client = "pixel", on = false)))
        assertEquals("Disconnect", ShortcutLogic.vpnLabel(PhoneVpn(client = "pixel", on = true)))
        assertEquals("Disconnect", ShortcutLogic.vpnLabel(PhoneVpn(client = "pixel", on = true, busy = true)))
        assertEquals("Connecting", ShortcutLogic.vpnLabel(PhoneVpn(client = null, on = false, busy = true)))
    }

    @Test
    fun `only the private shortcut action is accepted`() {
        assertTrue(ShortcutLogic.isAllowedToggleAction(ShortcutLogic.ACTION_TOGGLE))
        assertFalse(ShortcutLogic.isAllowedToggleAction(null))
        assertFalse(ShortcutLogic.isAllowedToggleAction("uk.devops.opsdesk.WIDGET_TOGGLE"))
        assertFalse(ShortcutLogic.isAllowedToggleAction("android.intent.action.VIEW"))
    }
}
