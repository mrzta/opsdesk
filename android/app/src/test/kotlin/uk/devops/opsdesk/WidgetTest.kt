package uk.devops.opsdesk

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class WidgetTest {
    @Test
    fun notSetUpShowsSetUpInAppAndOpensApp() {
        val state = WidgetLogic.describe(
            phone = PhoneVpn(client = null),
            lastExit = null,
            needsPermission = true,
            nowMs = 100_000L,
        )
        assertEquals(WidgetVpnStatus.NOT_SET_UP, state.status)
        assertEquals("Set up in the app", state.stateText)
        assertEquals("Set up", state.buttonText)
        assertFalse(state.isOn)
        assertFalse(state.showExitRow)
        assertTrue(state.opensAppOnButton)
        assertEquals("", state.exitText)
    }

    @Test
    fun offStateNeverShowsOnEvenWithErrorOrPermissionNeeded() {
        val off = WidgetLogic.describe(
            phone = PhoneVpn(client = "pixel", on = false, answered = false),
            lastExit = "home-uk",
            needsPermission = false,
            nowMs = 100_000L,
        )
        assertEquals(WidgetVpnStatus.OFF, off.status)
        assertEquals("Off", off.stateText)
        assertEquals("Turn on", off.buttonText)
        assertFalse(off.isOn)
        assertFalse(off.opensAppOnButton)
        assertTrue(off.showExitRow)
        assertEquals("Out through home-uk", off.exitText)

        // Even if answered were stale-true while on is false, it must never report On.
        val stale = WidgetLogic.describe(
            phone = PhoneVpn(client = "pixel", on = false, answered = true, error = "No connection"),
            lastExit = "",
            needsPermission = true,
            nowMs = 100_000L,
        )
        assertEquals(WidgetVpnStatus.OFF, stale.status)
        assertFalse(stale.isOn)
        assertEquals(WidgetDot.BAD, stale.dot)
        assertTrue(stale.opensAppOnButton)
        assertEquals("Out through this server", stale.exitText)
        assertTrue(stale.statusDescription.contains("No connection"))
    }

    @Test
    fun onConnectingTurningOffAndNoAnswerStates() {
        val now = 200_000L

        val on = WidgetLogic.describe(
            phone = PhoneVpn(client = "pixel", on = true, answered = true, connectedSinceMs = now - 5_000L),
            lastExit = "home-uk",
            needsPermission = false,
            nowMs = now,
        )
        assertEquals(WidgetVpnStatus.ON, on.status)
        assertEquals("On", on.stateText)
        assertEquals("Turn off", on.buttonText)
        assertTrue(on.isOn)
        assertEquals(WidgetDot.OK, on.dot)

        val starting = WidgetLogic.describe(
            phone = PhoneVpn(client = "pixel", on = false, busy = true),
            lastExit = "home-uk",
            needsPermission = false,
            nowMs = now,
        )
        assertEquals(WidgetVpnStatus.CONNECTING, starting.status)
        assertEquals("Connecting", starting.stateText)
        assertFalse(starting.buttonEnabled)
        assertFalse(starting.isOn)

        val waiting = WidgetLogic.describe(
            phone = PhoneVpn(client = "pixel", on = true, answered = false, connectedSinceMs = now - 2_000L),
            lastExit = "home-uk",
            needsPermission = false,
            nowMs = now,
        )
        assertEquals(WidgetVpnStatus.CONNECTING, waiting.status)
        assertEquals("Connecting", waiting.stateText)
        assertFalse(waiting.isOn)

        val noAnswerAfterWait = WidgetLogic.describe(
            phone = PhoneVpn(
                client = "pixel",
                on = true,
                answered = false,
                connectedSinceMs = now - WidgetLogic.NO_ANSWER_AFTER_MS - 1L,
            ),
            lastExit = "home-uk",
            needsPermission = false,
            nowMs = now,
        )
        assertEquals(WidgetVpnStatus.NO_ANSWER, noAnswerAfterWait.status)
        assertEquals("No answer", noAnswerAfterWait.stateText)
        assertEquals(WidgetDot.BAD, noAnswerAfterWait.dot)
        assertFalse(noAnswerAfterWait.isOn)

        val staleHandshake = WidgetLogic.describe(
            phone = PhoneVpn(client = "pixel", on = true, answered = false, lastHandshakeMs = now - 190_000L),
            lastExit = "home-uk",
            needsPermission = false,
            nowMs = now,
        )
        assertEquals(WidgetVpnStatus.NO_ANSWER, staleHandshake.status)
        assertFalse(staleHandshake.isOn)

        val turningOff = WidgetLogic.describe(
            phone = PhoneVpn(client = "pixel", on = true, busy = true, answered = true),
            lastExit = "home-uk",
            needsPermission = false,
            nowMs = now,
        )
        assertEquals(WidgetVpnStatus.TURNING_OFF, turningOff.status)
        assertEquals("Turning off", turningOff.stateText)
        assertFalse(turningOff.buttonEnabled)
        assertFalse(turningOff.isOn)
    }

    @Test
    fun exitLabelAndWidthThreshold() {
        assertEquals("", WidgetLogic.formatExitLabel(null, "home-uk"))
        assertEquals("Exit node: tap to choose", WidgetLogic.formatExitLabel("pixel", null))
        assertEquals("Out through this server", WidgetLogic.formatExitLabel("pixel", ""))
        assertEquals("Out through office", WidgetLogic.formatExitLabel("pixel", "office"))

        assertFalse(WidgetLogic.isWide(110))
        assertFalse(WidgetLogic.isWide(239))
        assertTrue(WidgetLogic.isWide(240))
        assertTrue(WidgetLogic.isWide(320))
    }

    @Test
    fun actionAllowlistsRejectUnknownActions() {
        assertTrue(WidgetLogic.isAllowedProviderAction("android.appwidget.action.APPWIDGET_UPDATE"))
        assertTrue(WidgetLogic.isAllowedProviderAction("android.appwidget.action.APPWIDGET_UPDATE_OPTIONS"))
        assertTrue(WidgetLogic.isAllowedProviderAction("android.appwidget.action.APPWIDGET_ENABLE_AND_UPDATE"))
        assertFalse(WidgetLogic.isAllowedProviderAction(null))
        assertFalse(WidgetLogic.isAllowedProviderAction("uk.devops.opsdesk.WIDGET_TOGGLE"))
        assertFalse(WidgetLogic.isAllowedProviderAction("android.intent.action.VIEW"))

        assertTrue(WidgetLogic.isAllowedToggleAction(WidgetLogic.ACTION_TOGGLE))
        assertFalse(WidgetLogic.isAllowedToggleAction(null))
        assertFalse(WidgetLogic.isAllowedToggleAction("android.appwidget.action.APPWIDGET_UPDATE"))

        assertTrue(WidgetLogic.isAllowedStatusLookAction(WidgetLogic.ACTION_STATUS_LOOK))
        assertFalse(WidgetLogic.isAllowedStatusLookAction(WidgetLogic.ACTION_TOGGLE))
        assertFalse(WidgetLogic.isAllowedStatusLookAction(null))
    }

    @Test
    fun statusLooksAreFiniteAndAllInFirstMinute() {
        assertEquals(listOf(5_000L, 15_000L, 30_000L, 60_000L), WidgetLogic.STATUS_LOOK_DELAYS_MS)
        assertTrue(WidgetLogic.STATUS_LOOK_DELAYS_MS.all { it in 1_000L..60_000L })
        assertEquals(60_000L, WidgetLogic.STATUS_LOOK_DELAYS_MS.maxOrNull())
    }
}
