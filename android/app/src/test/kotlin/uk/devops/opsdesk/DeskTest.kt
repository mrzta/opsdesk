package uk.devops.opsdesk

import java.io.File
import java.util.concurrent.TimeUnit
import okhttp3.tls.HeldCertificate
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The same cases as the Windows app's own tests in desktop/internal/desk. */
class DeskTest {
    private val server = "https://opsdesk.example.com:8090"

    @Test
    fun `messages from the page`() {
        mapOf(
            """{"action":"note","id":"a:1","title":"Disk full","body":"Check /","open":"#/m/web-1","urgent":true}""" to
                DeskMessage.Note("a:1", "Disk full", "Check /", "#/m/web-1", true),
            """ { "action" : "note","id":"b","title":"","body":"\u00e9\n\"","open":"#\/","urgent":false } """ to
                DeskMessage.Note("b", "", "é\n\"", "#/", false),
            """{"action":"unote","id":"a:1"}""" to DeskMessage.Unnote("a:1"),
            """{"action":"busy","on":true}""" to DeskMessage.Busy(true),
            """{"action":"update","do":"install"}""" to DeskMessage.Update("install"),
            """{"action":"vpn"}""" to DeskMessage.Vpn(""),
            """{"action":"vpn","open":"pc"}""" to DeskMessage.Vpn("pc"),
            """{"action":"vpn","open":"away"}""" to DeskMessage.Vpn("away"),
            """{"action":"session","on":false}""" to DeskMessage.Session(false),
            """{"on":true,"action":"offline"}""" to DeskMessage.Offline(true),
            """{"action":"scheme","id":"ocean"}""" to DeskMessage.Scheme("ocean"),
        ).forEach { (raw, want) -> assertEquals(raw, want, DeskBridge.parse(raw)) }

        fun note(id: String = "a", title: String = "t", body: String = "b", open: String = "#/", rest: String = "") =
            """{"action":"note","id":"$id","title":"$title","body":"$body","open":"$open","urgent":false$rest}"""
        assertTrue(DeskBridge.parse(note("i".repeat(200), "t".repeat(120), "b".repeat(300))) is DeskMessage.Note)
        listOf(
            "", "not json", "[]", "\"text\"", """{"action":"note"""", """{"action":5}""", """{"id":"a"}""",
            """{action:"vpn"}""", """{'action':'vpn'}""", """{"action":"vpn",}""", """{"action":"vpn"} x""", """{"action":"run"}""",
            note(rest = ""","extra":1"""), note(rest = ""","urgent":true"""), note(rest = ""","id":"b""""), note(id = ""),
            note(id = "i".repeat(201)), note(title = "t".repeat(121)), note(body = "b".repeat(301)), note(open = "#/updates"),
            note(open = "#/m/.."), note(open = "#/m/a b"), note(open = "#/m/" + "p".repeat(129)), note(title = "\\ud800"),
            note(title = "a\nb"), note(rest = " ".repeat(4096)),
            """{"action":"note","id":"a","title":"t","body":"b","open":"#/"}""",
            """{"action":"note","id":"a","title":null,"body":"b","open":"#/","urgent":false}""",
            """{"action":"note","id":"a","title":"t","body":"b","open":"#/","urgent":"true"}""",
            """{"action":"unote","id":""}""", """{"action":"busy"}""", """{"action":"busy","on":1}""", """{"action":"busy","on":null}""",
            """{"action":"busy","on":true,"on":false}""", """{"action":"update","do":"run"}""",
            """{"action":"update","do":"install","version":"9.9.9"}""", """{"action":"vpn","open":"vpn"}""", """{"action":"vpn","open":true}""",
            """{"action":"session","on":"true"}""", """{"action":"scheme","id":"Ocean"}""", """{"action":"scheme","id":"ocean","x":1}""",
        ).forEach { assertNull(it, DeskBridge.parse(it)) }
    }

    @Test
    fun `where the page may go`() {
        fun check(want: DeskNav.Verdict, vararg paths: String) = paths.forEach {
            assertEquals(it, want, DeskNav.mainFrame(server, if (it.startsWith("/")) server + it else it))
        }
        check(DeskNav.Verdict.ALLOW, "/desktop/", "/desktop/#/m/a", "/login", "/login/2fa", "/static/site.css", "/setup", "https://OPSDESK.example.com:8090/login")
        check(DeskNav.Verdict.DESKTOP, "/app", "/app/devices/uk", "/app?x=1")
        check(
            DeskNav.Verdict.REFUSE,
            "/", "/desktop", "/api/v1/session", "/desktop/../login", "/desktop/%2e%2e/login", "/login/%2Fx", "/login%5cx", "/login/%zz",
            "http://opsdesk.example.com:8090/login", "https://opsdesk.example.com/login", "https://other.example.com:8090/login",
            "https://user@opsdesk.example.com:8090/login", "https://opsdesk.example.com:8090@evil.example/login",
            "javascript:alert(1)", "about:blank", "file:///etc/passwd",
        )
        assertEquals(DeskNav.Verdict.ALLOW, DeskNav.mainFrame("https://a.example", "https://a.example:443/login"))
        assertTrue(DeskNav.sameOrigin("https://[fd00::1]:8090", "https://[fd00::1]:8090/x"))
        assertFalse(DeskNav.sameOrigin("http://a", "http://a/x"))

        assertTrue(DeskNav.outside(server, "https://nvd.nist.gov/vuln/detail/CVE-2026-1", true))
        assertTrue(DeskNav.outside(server, "http://10.8.0.2:3000/", true))
        assertFalse(DeskNav.outside(server, "http://10.8.0.2:3000/", false))
        listOf("https://user:pass@example.com/", "file://host/a", "intent://x#Intent;end", "javascript:alert(1)", "mailto:a@b.c", "https:///x")
            .forEach { assertFalse(it, DeskNav.outside(server, it, true)) }

        assertTrue(DeskNav.mayTalk(server, "$server/desktop/#/m/web-1"))
        listOf("/login", "/app", "/desktop", "/desktop/../login", "/desktop/%2e%2e/login").forEach { assertFalse(it, DeskNav.mayTalk(server, server + it)) }

        assertEquals("/api/v1/files/s3/a/b?key=x%20y", DeskNav.requestOn(server, "$server/api/v1/files/s3/a/b?key=x%20y#z"))
        assertNull(DeskNav.requestOn(server, "https://evil.example:8090/x"))

        listOf("/api/v1/session", "/api/stream", "/api/terminal/1", "/login", "/login/passkey/options", "/logout", "/setup", "/static/icon-192.png", "/manifest.webmanifest")
            .forEach { assertTrue(it, DeskNav.forServer(it)) }
        // Each of these gets a new session from the server, which ends the sign-in that is open.
        listOf("/", "/favicon.ico", "/apple-touch-icon.png", "/desktop", "/app", "/app/devices", "/sw.js", "/loginx", "/robots.txt", "/api/../app", "/static/..\\app")
            .forEach { assertFalse(it, DeskNav.forServer(it)) }
    }

    @Test
    fun `the packed screens`() {
        val files = mapOf("index.html" to "<html>", "assets/app.js" to "1", ".keep" to "")
        fun get(path: String, method: String = "GET") = DeskFilesServed.resolve(method, path) { files[it]?.toByteArray() }
        listOf("/desktop/", "/desktop/index.html", "/desktop/app/devices/web-1/vpn").forEach {
            val a = get(it)
            assertEquals(it, "200 text/html <html>", "${a.status} ${a.mime} ${String(a.body)}")
        }
        val js = get("/desktop/assets/app.js")
        assertEquals("text/javascript" to "utf-8", js.mime to js.charset)
        assertEquals("no-store" to "nosniff", js.headers["Cache-Control"] to js.headers["X-Content-Type-Options"])
        assertEquals(0, get("/desktop/assets/app.js", "HEAD").body.size)
        listOf("/desktop", "/login", "/desktop/none.js", "/desktop/.keep", "/desktop/../secret", "/desktop//index.html", "/desktop/a\\b")
            .forEach { assertEquals(it, 404, get(it).status) }
        assertEquals("GET, HEAD", get("/desktop/", "POST").headers["Allow"])

        // What the Windows app has, word for word.
        val go = File("../../desktop/internal")
        assertTrue(go.resolve("desk/page/page.go").readText().contains("const CSP = \"${DeskFilesServed.CSP}\""))
        val pages = go.resolve("window/schemes.go").readText().substringAfter("schemePages = ").substringBefore('\n')
        assertEquals(
            Regex(""""(\w+)": "([0-9A-F]{6})"""").findAll(pages).associate { it.groupValues[1] to it.groupValues[2].toInt(16) },
            DeskBridge.SCHEMES,
        )
    }

    @Test
    fun `only the accepted certificate, and only for its server`() {
        val good = HeldCertificate.Builder().commonName("opsdesk").build().certificate
        val other = HeldCertificate.Builder().commonName("opsdesk").build().certificate
        val old = HeldCertificate.Builder().commonName("opsdesk").validityInterval(0, TimeUnit.DAYS.toMillis(1)).build().certificate
        val pin = Tls.fingerprint(good)
        assertTrue(DeskNav.accepts(server, "$server/api/stream", pin, good))
        assertFalse(DeskNav.accepts(server, "https://evil.example:8090/", pin, good))
        assertFalse(DeskNav.accepts(server, "$server/", pin, other))
        assertFalse(DeskNav.accepts(server, "$server/", null, good))
        assertFalse(DeskNav.accepts(server, "$server/", pin, null))
        assertFalse(DeskNav.accepts(server, "$server/", Tls.fingerprint(old), old))
    }

    @Test
    fun `what the page is told, and names of saved files`() {
        val none = UpdateState()
        val found = UpdateState(Release("1.3.0", "x.apk"))
        assertEquals(DeskBridge.Row("idle"), DeskBridge.row(none, checking = false, mayInstall = true, said = ""))
        assertEquals("checking", DeskBridge.row(found, checking = true, mayInstall = true, said = "").state)
        assertEquals("getting", DeskBridge.row(found.copy(busy = true), checking = false, mayInstall = true, said = "").state)
        assertEquals("latest", DeskBridge.row(none, checking = false, mayInstall = true, said = "latest").state)
        assertEquals("waiting", DeskBridge.row(found, checking = false, mayInstall = false, said = "allow").state)
        val ready = DeskBridge.row(found, checking = false, mayInstall = false, said = "")
        assertEquals("ready" to "1.3.0", ready.state to ready.next)
        val told = JSONObject(DeskBridge.host(true, "vpn", "1.2.0", ready, "phone"))
        assertEquals("phone", told.getJSONObject("host").getString("client"))
        assertEquals("phone", told.getJSONObject("host").getString("kind"))
        assertTrue(told.getJSONObject("host").getBoolean("up"))
        assertEquals("1.2.0", told.getJSONObject("update").getString("version"))

        val limiter = DeskBridge.Limiter()
        repeat(10) { assertTrue(limiter.allow(1_000L * it)) }
        assertFalse(limiter.allow(10_000))
        assertTrue(limiter.allow(60_000))

        assertEquals("é b.zip", Api.fileName("attachment; filename*=UTF-8''%C3%A9%20b.zip"))
        assertEquals("a.txt", Api.fileName("attachment; filename=\"a.txt\""))
        mapOf("../../a.txt" to "a.txt", "C:\\b.txt" to "b.txt", ".." to "download", "a:b?.log" to "a_b_.log", "" to "download")
            .forEach { (raw, safe) -> assertEquals(safe, DeskFiles.safeName(raw)) }
        assertEquals(120, DeskFiles.safeName("x".repeat(300) + ".csv").length)
        assertTrue(DeskFiles.isApp("a.APK ") && !DeskFiles.isApp("a.apk.txt"))
    }
}
