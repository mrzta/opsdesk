package uk.devops.opsdesk

import java.io.File
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Tests the Android copy of the rules in desktop/internal/desk and frontend/desktop/bridge.ts. */
class DeskRulesTest {
    private val server = "https://opsdesk.example.com:8090"

    @Test
    fun `all page message kinds pass and unknown fields do not`() {
        mapOf(
            """{"action":"note","id":"a:1","title":"Disk full","body":"Check /","open":"#/m/web-1","urgent":true}""" to
                DeskMessage.Note("a:1", "Disk full", "Check /", "#/m/web-1", true),
            """{"action":"unote","id":"a:1"}""" to DeskMessage.Unnote("a:1"),
            """{"action":"busy","on":true}""" to DeskMessage.Busy(true),
            """{"action":"session","on":false}""" to DeskMessage.Session(false),
            """{"action":"offline","on":true}""" to DeskMessage.Offline(true),
            """{"action":"scheme","id":"ocean"}""" to DeskMessage.Scheme("ocean"),
            """{"action":"update","do":"state"}""" to DeskMessage.Update("state"),
            """{"action":"update","do":"check"}""" to DeskMessage.Update("check"),
            """{"action":"update","do":"install"}""" to DeskMessage.Update("install"),
            """{"action":"vpn"}""" to DeskMessage.Vpn(""),
            """{"action":"vpn","open":"pc"}""" to DeskMessage.Vpn("pc"),
            """{"action":"vpn","open":"away"}""" to DeskMessage.Vpn("away"),
        ).forEach { (raw, want) -> assertEquals(raw, want, DeskBridge.parse(raw)) }

        listOf(
            """{"action":"run"}""",
            """{"action":"busy","on":true,"extra":1}""",
            """{"action":"busy","on":true,"on":false}""",
            """{"action":"busy","on":1}""",
            """{"action":"update","do":"install","version":"9.9.9"}""",
            """{"action":"vpn","open":true}""",
            """{"action":"vpn","open":"pc","extra":1}""",
            """{"action":"scheme","id":"neon"}""",
            """{"action":"scheme","id":"ocean","x":1}""",
        ).forEach { assertNull(it, DeskBridge.parse(it)) }
    }

    @Test
    fun `messages reject duplicate bad text and wrong limits`() {
        fun note(id: String = "a", title: String = "t", body: String = "b", open: String = "#/", rest: String = "") =
            """{"action":"note","id":"$id","title":"$title","body":"$body","open":"$open","urgent":false$rest}"""

        assertTrue(DeskBridge.parse(note("i".repeat(200), "t".repeat(120), "b".repeat(300))) is DeskMessage.Note)
        listOf(
            "", "[]", """"text"""", """{"action":"vpn"} trailing""",
            note(id = ""), note(id = "i".repeat(201)), note(title = "t".repeat(121)),
            note(body = "b".repeat(301)), note(open = "#/updates"), note(open = "#/m/.."),
            note(open = "#/m/a b"), note(open = "#/m/" + "p".repeat(129)),
            note(title = "\\ud800"),
            note(rest = ""","id":"b""""), note(rest = ""","urgent":true"""),
            note(rest = ""","extra":1""""),
            """{"action":"note","id":"a","title":null,"body":"b","open":"#/","urgent":false}""",
            """{"action":"unote","id":""}""",
        ).forEach { assertNull(it, DeskBridge.parse(it)) }
    }

    @Test
    fun `main frame allows only its own app and login pages`() {
        fun check(want: DeskNav.Verdict, vararg paths: String) = paths.forEach {
            assertEquals(it, want, DeskNav.mainFrame(server, if (it.startsWith("/")) server + it else it))
        }
        check(DeskNav.Verdict.ALLOW, "/desktop/", "/desktop/assets/app.js", "/login", "/login/2fa",
            "/static/site.css", "/manifest.webmanifest", "/setup",
            "https://OPSDESK.example.com:8090/login")
        check(DeskNav.Verdict.DESKTOP, "/app", "/app/", "/app/devices/uk", "/app?x=1")
        check(DeskNav.Verdict.REFUSE, "/", "/desktop", "/api/v1/session", "/desktop/../login",
            "/desktop/%2e%2e/login", "/login/%2F/other", "/login/%5c/other",
            "/login/%2Fx", "/login/%zz")
    }

    @Test
    fun `navigation refuses other host port userinfo and unsafe schemes`() {
        listOf(
            "http://opsdesk.example.com:8090/login",
            "https://opsdesk.example.com/login",
            "https://opsdesk.example.com:8091/login",
            "https://other.example.com:8090/login",
            "https://user@opsdesk.example.com:8090/login",
            "https://opsdesk.example.com:8090@evil.example/login",
            "javascript:alert(1)", "intent://x#Intent;end", "about:blank", "file:///etc/passwd",
        ).forEach { assertEquals(it, DeskNav.Verdict.REFUSE, DeskNav.mainFrame(server, it)) }

        assertTrue(DeskNav.sameOrigin("https://a.example", "https://a.example:443/x"))
        assertFalse(DeskNav.sameOrigin("http://a.example", "http://a.example/x"))
        assertFalse(DeskNav.sameOrigin(server, "https://opsdesk.example.com:8090@evil.example/x"))
    }

    @Test
    fun `outside links require a tap and a plain web address`() {
        assertTrue(DeskNav.outside(server, "https://nvd.nist.gov/vuln/CVE", true))
        assertTrue(DeskNav.outside(server, "http://10.8.0.2:3000/", true))
        assertFalse(DeskNav.outside(server, "http://10.8.0.2:3000/", false))
        listOf(
            "https://user:pass@example.com/", "https://opsdesk.example.com:8090",
            "file://host/a", "intent://x#Intent;end", "javascript:alert(1)",
            "mailto:a@b.c", "https:///x",
        ).forEach { assertFalse(it, DeskNav.outside(server, it, true)) }
    }

    @Test
    fun `only desktop sources may post messages and downloads stay on origin`() {
        assertTrue(DeskNav.mayTalk(server, "$server/desktop/#/m/web-1"))
        listOf("/login", "/app", "/desktop", "/desktop/../login", "/desktop/%2e%2e/login")
            .forEach { assertFalse(it, DeskNav.mayTalk(server, server + it)) }

        assertEquals("/api/v1/files/s3/a/b?key=x%20y", DeskNav.requestOn(server, "$server/api/v1/files/s3/a/b?key=x%20y#z"))
        assertNull(DeskNav.requestOn(server, "https://evil.example:8090/x"))
        assertEquals("/desktop/", DeskNav.requestOn(server, "$server/desktop/"))
    }

    @Test
    fun `packed files use the same status headers and types`() {
        val files = mapOf(
            "index.html" to "<html>",
            "assets/app.js" to "1",
            "assets/app.css" to "body{}",
            "assets/app.json" to "{}",
            "assets/app.svg" to "<svg/>",
            "assets/app.wasm" to "w",
            ".keep" to "",
        )
        fun get(path: String, method: String = "GET") =
            DeskFilesServed.resolve(method, path) { files[it]?.toByteArray() }

        listOf("/desktop/", "/desktop/index.html", "/desktop/app/devices/web-1/vpn").forEach {
            val answer = get(it)
            assertEquals(200, answer.status)
            assertEquals("text/html", answer.mime)
            assertEquals("utf-8", answer.charset)
        }
        mapOf(
            "/desktop/assets/app.js" to "text/javascript",
            "/desktop/assets/app.css" to "text/css",
            "/desktop/assets/app.json" to "application/json",
            "/desktop/assets/app.svg" to "image/svg+xml",
            "/desktop/assets/app.wasm" to "application/wasm",
        ).forEach { (path, type) ->
            val answer = get(path)
            assertEquals(type, answer.mime)
        }
        val js = get("/desktop/assets/app.js")
        assertEquals("no-store", js.headers["Cache-Control"])
        assertEquals("nosniff", js.headers["X-Content-Type-Options"])
        assertTrue(js.headers["Content-Security-Policy"] == DeskFilesServed.CSP)
        assertEquals(0, get("/desktop/assets/app.js", "HEAD").body.size)

        listOf("/desktop", "/login", "/desktop/none.js", "/desktop/.keep",
            "/desktop/../secret", "/desktop/%2e%2e/secret", "/desktop//index.html",
            "/desktop/a\\b", "/desktop/a\rb").forEach { assertEquals(it, 404, get(it).status) }
        val post = get("/desktop/", "POST")
        assertEquals(405, post.status)
        assertEquals("GET, HEAD", post.headers["Allow"])
    }

    @Test
    fun `packed CSP schemes and file names match the desktop sources`() {
        val go = File("../../desktop/internal")
        assertTrue(go.resolve("desk/page/page.go").readText().contains("const CSP = \"${DeskFilesServed.CSP}\""))
        val pages = go.resolve("window/schemes.go").readText().substringAfter("schemePages = ").substringBefore('\n')
        assertEquals(
            Regex(""""(\w+)": "([0-9A-F]{6})"""").findAll(pages).associate { it.groupValues[1] to it.groupValues[2].toInt(16) },
            DeskBridge.SCHEMES,
        )

        mapOf(
            "../../a.txt" to "a.txt",
            """C:\b.txt""" to "b.txt",
            ".." to "download",
            "a:b?.log" to "a_b_.log",
            "" to "download",
        ).forEach { (raw, safe) -> assertEquals(safe, DeskFiles.safeName(raw)) }
        assertTrue(DeskFiles.isApp("a.APK "))
        assertFalse(DeskFiles.isApp("a.apk.txt"))
    }

    @Test
    fun `host state and update rows have the phone bridge shape`() {
        val none = UpdateState()
        val found = UpdateState(Release("1.3.0", "x.apk"))
        assertEquals(DeskBridge.Row("idle"), DeskBridge.row(none, false, true, ""))
        assertEquals("checking", DeskBridge.row(found, true, true, "").state)
        assertEquals("getting", DeskBridge.row(found.copy(busy = true), false, true, "").state)
        assertEquals("latest", DeskBridge.row(none, false, true, "latest").state)
        assertEquals("waiting", DeskBridge.row(found, false, false, "allow").state)

        val told = JSONObject(DeskBridge.host(true, "vpn", "1.2.0", DeskBridge.row(found, false, true, "")))
        assertEquals("phone", told.getJSONObject("host").getString("kind"))
        assertTrue(told.getJSONObject("host").getBoolean("up"))
        assertEquals("vpn", told.getJSONObject("host").getString("section"))
        assertEquals("1.2.0", told.getJSONObject("update").getString("version"))
    }

    @Test
    fun `the note limiter and known places match the desktop rules`() {
        val limiter = DeskBridge.Limiter()
        repeat(10) { assertTrue(limiter.allow(1_000L * it)) }
        assertFalse(limiter.allow(10_000))
        assertTrue(limiter.allow(60_000))

        assertTrue(DeskBridge.knownPlace("#/"))
        assertTrue(DeskBridge.knownPlace("#/m/web-1"))
        listOf("#/updates", "#/m/..", "#/m/a b", "#/m/" + "p".repeat(129))
            .forEach { assertFalse(it, DeskBridge.knownPlace(it)) }
    }
}
