package uk.devops.opsdesk

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class UnlockTest {
    @Test
    fun `a cold start is locked only when the lock was chosen`() {
        assertTrue(UnlockGate(true).locked.value)
        val off = UnlockGate(false)
        off.entered(0)
        off.left(10)
        off.entered(10 + UnlockGate.AWAY_MS * 5)
        off.left(20 + UnlockGate.AWAY_MS * 5)
        off.fresh()
        assertFalse(off.locked.value)
    }

    @Test
    fun `it locks after a minute away and not before`() {
        val gate = UnlockGate(true)
        gate.entered(1_000)
        assertTrue(gate.locked.value) // coming to the front opens nothing
        gate.opened()
        gate.left(2_000)
        gate.entered(2_000 + UnlockGate.AWAY_MS - 1)
        assertFalse(gate.locked.value)
        gate.left(100_000)
        gate.entered(100_000 + UnlockGate.AWAY_MS)
        assertTrue(gate.locked.value)
    }

    @Test
    fun `a clock that went back locks`() {
        val gate = UnlockGate(true)
        gate.entered(5_000)
        gate.opened()
        gate.left(6_000)
        gate.entered(5_999)
        assertTrue(gate.locked.value)
    }

    @Test
    fun `going from one window of the app to another is not leaving it`() {
        val gate = UnlockGate(true)
        gate.entered(0)
        gate.opened()
        gate.entered(10) // the second window starts before the first one stops
        gate.left(20)
        gate.fresh() // and a new window over one in front is no new start
        assertFalse(gate.locked.value)
        gate.left(30)
        gate.fresh()
        assertTrue(gate.locked.value)
    }

    @Test
    fun `choosing the lock keeps the app open and switching it off opens it`() {
        val gate = UnlockGate(false)
        gate.entered(0)
        gate.choose(true)
        assertTrue(gate.on.value)
        assertFalse(gate.locked.value)
        gate.left(1)
        gate.entered(1 + UnlockGate.AWAY_MS)
        assertTrue(gate.locked.value)
        gate.choose(false)
        assertFalse(gate.on.value)
        assertFalse(gate.locked.value)
    }

    @Test
    fun `every error of Android leaves a way on and a closed window says nothing`() {
        assertEquals("", UnlockRules.said(5))
        assertEquals("", UnlockRules.said(10))
        assertEquals(UnlockRules.TOO_MANY, UnlockRules.said(7))
        assertEquals(UnlockRules.TOO_MANY, UnlockRules.said(9))
        assertEquals(UnlockRules.NO_LOCK, UnlockRules.said(14))
        for (code in (1..20) - setOf(5, 10)) {
            val said = UnlockRules.said(code)
            assertTrue("$code", said.contains("ry again") || said.contains("password"))
            assertEquals("$code", said.contains("password"), UnlockRules.passwordToo(screenLock = true, said))
        }
    }

    @Test
    fun `the password takes the phone off its VPN only when Android cannot ask who it is`() {
        assertFalse(UnlockRules.passwordToo(screenLock = true, "")) // closed, or not asked yet
        for (code in listOf(3, 5, 7, 9, 10)) assertFalse("$code", UnlockRules.passwordToo(screenLock = true, UnlockRules.said(code)))
        for (code in listOf(1, 11, 12, 14, 15)) assertTrue("$code", UnlockRules.passwordToo(screenLock = true, UnlockRules.said(code)))
        assertTrue(UnlockRules.passwordToo(screenLock = false, ""))
    }

    @Test
    fun `with the lock on nothing outside the app takes the phone off its VPN`() {
        val on = PhoneVpn(client = "pixel", on = true)
        val off = PhoneVpn(client = "pixel", on = false)
        assertTrue(UnlockRules.opensApp(on, needsPermission = false, lockOn = true))
        assertFalse(UnlockRules.opensApp(on, needsPermission = false, lockOn = false))
        assertFalse(UnlockRules.opensApp(off, needsPermission = false, lockOn = true)) // on is always fine
        assertTrue(UnlockRules.opensApp(off, needsPermission = true, lockOn = false))
        assertTrue(UnlockRules.opensApp(PhoneVpn(), needsPermission = false, lockOn = false)) // nothing is set up

        // Android does not let a widget open the app by itself later, so its button does that at once.
        assertTrue(WidgetLogic.describe(on, null, false, 0, lockOn = true).opensAppOnButton)
        assertFalse(WidgetLogic.describe(on, null, false, 0).opensAppOnButton)
        assertFalse(WidgetLogic.describe(off, null, false, 0, lockOn = true).opensAppOnButton)
    }
}
