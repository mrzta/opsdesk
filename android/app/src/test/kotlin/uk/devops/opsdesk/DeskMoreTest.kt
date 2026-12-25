package uk.devops.opsdesk

import java.util.Base64
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class DeskMoreTest {
    private val origin = "https://vpn.example.org"

    // ------------------------------------------------------------ data: downloads

    @Test
    fun parsesBase64DataUrl() {
        val text = "hello world"
        val encoded = Base64.getEncoder().encodeToString(text.toByteArray(Charsets.UTF_8))
        val parsed = DeskMore.parseDataUrl("data:text/plain;base64,$encoded", "note.txt")
        assertNotNull(parsed)
        assertEquals("note.txt", parsed!!.name)
        assertEquals("text/plain", parsed.mimeType)
        assertArrayEquals(text.toByteArray(Charsets.UTF_8), parsed.bytes)
    }

    @Test
    fun parsesPlainPercentEncodedDataUrlAndPreservesPlus() {
        val parsed = DeskMore.parseDataUrl("data:text/csv,a+b%2Cc%20d")
        assertNotNull(parsed)
        assertEquals("download.csv", parsed!!.name)
        assertEquals("text/csv", parsed.mimeType)
        assertEquals("a+b,c d", String(parsed.bytes, Charsets.UTF_8))
    }

    @Test
    fun refusesApkDataUrlAndMalformedDataUrl() {
        val encoded = Base64.getEncoder().encodeToString(byteArrayOf(1, 2, 3))
        assertNull(DeskMore.parseDataUrl("data:application/octet-stream;base64,$encoded", "evil.apk"))
        assertNull(DeskMore.parseDataUrl("data:text/plain;base64,!!!not-base64!!!", "ok.txt"))
        assertNull(DeskMore.parseDataUrl("https://vpn.example.org/file.txt", "file.txt"))
        assertNull(DeskMore.parseDataUrl("data:no-comma"))
    }

    // ------------------------------------------------------------ same-origin new windows

    @Test
    fun classifiesSameOriginWindowTargets() {
        assertEquals(
            SameOriginWindowAction.IN_APP_TERMINAL,
            DeskMore.classifySameOriginWindow(origin, "$origin/app/terminal?host=srv1"),
        )
        assertEquals(
            SameOriginWindowAction.DOWNLOAD,
            DeskMore.classifySameOriginWindow(origin, "$origin/api/v1/files/clients/phone/config"),
        )
        assertEquals(
            SameOriginWindowAction.EXTERNAL_BROWSER,
            DeskMore.classifySameOriginWindow(origin, "$origin/i/secret-token"),
        )
        assertEquals(
            SameOriginWindowAction.IN_APP_DESKTOP,
            DeskMore.classifySameOriginWindow(origin, "$origin/app/devices/srv1"),
        )
        assertEquals(
            SameOriginWindowAction.REFUSE,
            DeskMore.classifySameOriginWindow(origin, "$origin/app/../admin"),
        )
        assertEquals(
            SameOriginWindowAction.REFUSE,
            DeskMore.classifySameOriginWindow(origin, "https://evil.example/app/terminal"),
        )
    }

    @Test
    fun rewritesTerminalUrlKeepingQuery() {
        assertEquals(
            "$origin/desktop/app/terminal?host=abc&guest=101",
            DeskMore.rewriteTerminalUrl(origin, "$origin/app/terminal?host=abc&guest=101"),
        )
        assertNull(DeskMore.rewriteTerminalUrl(origin, "$origin/app/devices"))
    }

    // ------------------------------------------------------------ external links

    @Test
    fun externalLinkPolicyEnforcesTapAndAllowedSchemes() {
        assertTrue(DeskMore.mayOpenOutside(origin, "https://docs.example.com/guide", tapped = true))
        assertTrue(DeskMore.mayOpenOutside(origin, "http://example.com", tapped = true))
        assertTrue(DeskMore.mayOpenOutside(origin, "mailto:admin@example.com", tapped = true))
        assertTrue(DeskMore.mayOpenOutside(origin, "tel:+441234567890", tapped = true))
        assertTrue(DeskMore.mayOpenOutside(origin, "tel:12", tapped = true))

        assertFalse(DeskMore.mayOpenOutside(origin, "https://docs.example.com", tapped = false))
        assertFalse(DeskMore.mayOpenOutside(origin, "$origin/devices", tapped = true))
        assertFalse(DeskMore.mayOpenOutside(origin, "javascript:alert(1)", tapped = true))
        assertFalse(DeskMore.mayOpenOutside(origin, "file:///etc/passwd", tapped = true))
        assertFalse(DeskMore.mayOpenOutside(origin, "intent://scan/#Intent;end", tapped = true))
        assertFalse(DeskMore.mayOpenOutside(origin, "mailto:not-an-email", tapped = true))
        assertFalse(DeskMore.mayOpenOutside(origin, "tel:abc", tapped = true))
    }

    // ------------------------------------------------------------ passkeys (WebAuthn)

    @Test
    fun webAuthnEligibilityChecksSupportPinAndHostname() {
        assertEquals(
            WebAuthnMode.UNSUPPORTED,
            DeskMore.webAuthnMode(origin, pin = null, supportedByWebView = false),
        )
        assertEquals(
            WebAuthnMode.BLOCKED_SELF_SIGNED,
            DeskMore.webAuthnMode(origin, pin = "AA:BB", supportedByWebView = true),
        )
        assertEquals(
            WebAuthnMode.BLOCKED_NOT_HOSTNAME,
            DeskMore.webAuthnMode("https://192.168.1.10:8090", pin = null, supportedByWebView = true),
        )
        assertEquals(
            WebAuthnMode.BLOCKED_NOT_HOSTNAME,
            DeskMore.webAuthnMode("https://[fd00::1]:8090", pin = null, supportedByWebView = true),
        )
        assertEquals(
            WebAuthnMode.BLOCKED_NOT_HOSTNAME,
            DeskMore.webAuthnMode("https://opsdesk", pin = null, supportedByWebView = true),
        )
        assertEquals(
            WebAuthnMode.ELIGIBLE_FOR_BROWSER,
            DeskMore.webAuthnMode(origin, pin = null, supportedByWebView = true, hasAssetLinks = false),
        )
        assertEquals(
            WebAuthnMode.ELIGIBLE_FOR_APP,
            DeskMore.webAuthnMode(origin, pin = null, supportedByWebView = true, hasAssetLinks = true),
        )
    }

    // ------------------------------------------------------------ incoming share & folder upload

    @Test
    fun validatesSharedUrisAndRelativeUploadPaths() {
        assertTrue(DeskMore.isAllowedSharedUri("content://com.android.providers.downloads/document/42", "uk.devops.opsdesk"))
        assertFalse(DeskMore.isAllowedSharedUri("file:///sdcard/secret.txt", "uk.devops.opsdesk"))
        assertFalse(DeskMore.isAllowedSharedUri("content://uk.devops.opsdesk/private", "uk.devops.opsdesk"))
        assertFalse(DeskMore.isAllowedSharedUri("content://uk.devops.opsdesk.files/cache/a", "uk.devops.opsdesk"))

        assertEquals("photos/2026/a.png", DeskMore.safeRelativeUploadPath("photos\\2026/a.png"))
        assertNull(DeskMore.safeRelativeUploadPath("../secret"))
        assertNull(DeskMore.safeRelativeUploadPath("a/./b"))
        assertNull(DeskMore.safeRelativeUploadPath(""))
    }

    // ------------------------------------------------------------ opsdeskMore bridge

    @Test
    fun `behind the lock the page can only tidy up`() {
        assertTrue(DeskMore.whileLocked("""{"action":"clipClear","expected":"old"}"""))
        assertTrue(DeskMore.whileLocked("""{"action":"wakeLock","on":false}"""))
        listOf("""{"action":"clipRead","id":"req-1"}""", """{"action":"clipWrite","text":"x","sensitive":true}""", """{"action":"wakeLock","on":true}""", "x")
            .forEach { assertFalse(it, DeskMore.whileLocked(it)) }
    }

    @Test
    fun parsesValidBridgeMessagesAndRejectsBadOnes() {
        assertEquals(
            DeskMoreMessage.ClipboardWrite("secret", sensitive = true),
            DeskMore.parseMessage("""{"action":"clipWrite","text":"secret","sensitive":true}"""),
        )
        assertEquals(
            DeskMoreMessage.ClipboardRead("req-1"),
            DeskMore.parseMessage("""{"action":"clipRead","id":"req-1"}"""),
        )
        assertEquals(
            DeskMoreMessage.ClipboardClear("old"),
            DeskMore.parseMessage("""{"action":"clipClear","expected":"old"}"""),
        )
        assertEquals(
            DeskMoreMessage.ClipboardClear(""),
            DeskMore.parseMessage("""{"action":"clipClear"}"""),
        )
        assertEquals(
            DeskMoreMessage.WakeLock(true),
            DeskMore.parseMessage("""{"action":"wakeLock","on":true}"""),
        )
        assertEquals(DeskMoreMessage.Print, DeskMore.parseMessage("""{"action":"print"}"""))
        assertEquals(DeskMoreMessage.PickFolder, DeskMore.parseMessage("""{"action":"pickFolder"}"""))
        assertEquals(
            DeskMoreMessage.ShareText("Note", "hello", "https://vpn.example.org/i/abc"),
            DeskMore.parseMessage("""{"action":"share","title":"Note","text":"hello","url":"https://vpn.example.org/i/abc"}"""),
        )

        // Rejected cases: duplicate fields, extra fields, bad URL scheme, bad id, wrong types
        assertNull(DeskMore.parseMessage("""{"action":"print","extra":"no"}"""))
        assertNull(DeskMore.parseMessage("""{"action":"print","action":"print"}"""))
        assertNull(DeskMore.parseMessage("""{"action":"clipRead","id":"../bad"}"""))
        assertNull(DeskMore.parseMessage("""{"action":"clipWrite","text":"x","sensitive":"yes"}"""))
        assertNull(DeskMore.parseMessage("""{"action":"share","title":"t","text":"b","url":"javascript:alert(1)"}"""))
        assertNull(DeskMore.parseMessage("""{"action":"unknown"}"""))
        assertNull(DeskMore.parseMessage("""{"action":"print"} trailing"""))
    }
}
