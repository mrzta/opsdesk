package uk.devops.opsdesk

import java.net.InetAddress
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import okhttp3.tls.HandshakeCertificates
import okhttp3.tls.HeldCertificate
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/** The exit node change against a server that answers like OpsDesk, without a phone. */
class ExitTest {
    private val held = HeldCertificate.Builder().commonName("opsdesk").build()
    private val server = MockWebServer()
    private lateinit var api: ExitApi

    // What the server has now.
    @Volatile private var exit = ""
    @Volatile private var full = false
    private val writes = AtomicInteger()

    /** What the server does with a change; the usual is to make it. */
    @Volatile private var onWrite: (String) -> MockResponse = ::change

    /** Instead of the list, when not null. */
    @Volatile private var onList: () -> MockResponse? = { null }

    private val memory = object : ExitMemory {
        private val saved = ConcurrentHashMap<String, String>()
        override fun lastExit(client: String?): String? = client?.let { saved[it] }
        override fun saveLastExit(client: String?, node: String) {
            if (client != null) saved[client] = node
        }
    }

    private class Web(private val api: Api) : ExitApi {
        override fun settings(client: String): String = read("clients.get_config?name=$client").getString("config")
        override fun read(op: String): JSONObject = api.get("/api/v1/ops/$op")
        override fun change(op: String, input: JSONObject): JSONObject = api.post("/api/v1/ops/$op", input)
    }

    /** A phone that only sends the home network through the VPN, and is connected. */
    private class Phone : ExitVpn {
        override val phone = MutableStateFlow(PhoneVpn(ME, on = true, answered = true, traffic = TrafficMode.SPLIT))

        @Volatile var settings: String? = config(false)
        val applied = AtomicInteger()

        override fun savedSettings(): String? = settings

        override suspend fun replaceSettings(client: String, settings: String): String? {
            applied.incrementAndGet()
            this.settings = settings
            phone.update { it.copy(traffic = PhoneLogic.parseConfigSummary(settings).traffic) }
            return null
        }

        override fun look() = Unit
    }

    private val vpn = Phone()
    private val noted = mutableListOf<Pair<Boolean, String>>()
    private val exits = ExitController(memory, { worked, text -> noted += worked to text }, pause = {})

    @Before
    fun up() {
        server.useHttps(HandshakeCertificates.Builder().heldCertificate(held).build().sslSocketFactory(), false)
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                val path = request.path.orEmpty()
                return when {
                    path.startsWith("/api/v1/ops/clients.get_config?") -> ok(JSONObject().put("config", config(full)).toString())
                    path == "/api/v1/ops/links.list" -> onList() ?: list()
                    path == "/api/v1/ops/links.set_exit" -> {
                        writes.incrementAndGet()
                        val sent = JSONObject(request.body.readUtf8())
                        assertEquals(ME, sent.getString("device"))
                        onWrite(sent.getString("node"))
                    }
                    else -> refused(404, "not_found", "No.")
                }
            }
        }
        server.start(InetAddress.getByName("127.0.0.1"), 0)
        api = Web(Api("https://127.0.0.1:${server.port}", Tls.fingerprint(held.certificate)))
    }

    @After
    fun down() = server.shutdown()

    private fun ok(result: String) = MockResponse().setBody("""{"ok":true,"result":$result}""")

    private fun refused(status: Int, code: String, message: String) =
        MockResponse().setResponseCode(status).setBody("""{"ok":false,"error":{"code":"$code","message":"$message"}}""")

    private fun signedOut() = MockResponse().setResponseCode(401).setBody("""{"error":"login required"}""")

    /** Something in between answers: whether the server did anything is not known. */
    private fun gateway() = MockResponse().setResponseCode(502).setBody("<html>")

    private fun list(): MockResponse {
        val now = if (exit.isEmpty()) "{}" else """{"$ME":"$exit"}"""
        val nodes = listOf("paris", "oslo").joinToString(",") { """{"name":"$it","exit":true,"alive":true,"lost":0,"devices":[]}""" }
        return ok("""{"nodes":[$nodes],"exits":$now,"devices":[{"name":"$ME","full":$full}]}""")
    }

    /** As links.set_exit does it: with an exit node all traffic goes through the VPN. */
    private fun change(node: String): MockResponse {
        val fresh = node.isNotEmpty() && !full
        exit = node
        if (fresh) full = true
        return ok("""{"device":"$ME","node":"$node","new_config":$fresh}""")
    }

    private val now get() = exits.ui.value

    @Test
    fun `a change is sent once, and the phone gets the new settings`() = runBlocking<Unit> {
        exits.load(api, ME, vpn)
        assertFalse("asks before all traffic goes through the VPN", exits.requestChange("paris", ME, vpn))
        assertEquals("paris", now.pendingConfirm?.node)

        exits.choose("paris", api, ME, vpn)
        assertEquals(1, writes.get())
        assertEquals(1, vpn.applied.get())
        assertEquals("paris", now.snapshot?.exits?.get(ME))
        assertEquals("paris", memory.lastExit(ME))
        assertEquals("Your internet now leaves through paris.", now.result)
        assertNull(now.error)
        assertNull(now.pendingConfirm)

        // Back to the server itself: all traffic stays in the VPN, so there is nothing to load again.
        exits.choose("", api, ME, vpn)
        assertEquals("Your internet now leaves through your server.", now.result)
        assertEquals(1, vpn.applied.get())
        assertEquals(listOf(true to "Exit node chosen: paris", true to "Exit node chosen: the own server"), noted)

        // Changed on the server's own page: the news here is old.
        exit = "oslo"
        exits.load(api, ME, vpn)
        assertEquals("oslo", now.lastKnownExit)
        assertNull(now.result)
    }

    @Test
    fun `the page and the widget at once make one change`() = runBlocking<Unit> {
        exits.load(api, ME, vpn)
        val go = CountDownLatch(1)
        onWrite = { node ->
            go.await(10, TimeUnit.SECONDS)
            change(node)
        }
        val page = launch(Dispatchers.IO) { exits.choose("paris", api, ME, vpn) }
        exits.ui.first { it.changing }
        exits.choose("oslo", api, ME, vpn)
        exits.load(api, ME, vpn)
        assertFalse(exits.requestChange("oslo", ME, vpn))
        assertEquals("paris", now.changingTo)
        go.countDown()
        page.join()
        assertEquals(1, writes.get())
        assertEquals("paris", now.lastKnownExit)
        assertFalse(now.changing)
    }

    @Test
    fun `a page that closes leaves nothing busy`() = runBlocking<Unit> {
        val go = CountDownLatch(1)
        onWrite = { node ->
            go.await(10, TimeUnit.SECONDS)
            change(node)
        }
        val changing = launch(Dispatchers.IO) { exits.choose("paris", api, ME, vpn) }
        exits.ui.first { it.changing }
        changing.cancel()
        go.countDown()
        changing.join()
        assertFalse(now.changing)
        assertFalse(now.reloadingConfig)

        val asked = CountDownLatch(1)
        val answer = CountDownLatch(1)
        onList = {
            asked.countDown()
            answer.await(10, TimeUnit.SECONDS)
            null
        }
        val loading = launch(Dispatchers.IO) { exits.load(api, ME, vpn) }
        assertTrue(asked.await(10, TimeUnit.SECONDS))
        assertTrue(now.loading)
        loading.cancel()
        answer.countDown()
        loading.join()
        assertFalse(now.loading)

        onList = { null }
        onWrite = ::change
        exits.choose("oslo", api, ME, vpn)
        assertEquals("oslo", now.lastKnownExit)
    }

    @Test
    fun `a lost answer is not sent again, and what the server does later still counts`() = runBlocking<Unit> {
        val reads = AtomicInteger()
        onWrite = { gateway() }
        onList = {
            if (reads.incrementAndGet() == 3) change("paris")
            null
        }
        exits.choose("paris", api, ME, vpn)
        assertEquals(1, writes.get())
        assertEquals(4, reads.get()) // the last one is for the address in the message
        assertNull(now.error)
        assertEquals("paris", now.lastKnownExit)
        assertEquals(1, vpn.applied.get())

        onList = { null }
        exits.choose("oslo", api, ME, vpn)
        assertEquals(2, writes.get())
        assertEquals("Exit node not changed. The server uses paris.", now.error)
    }

    @Test
    fun `a refused change leaves the phone's own settings alone`() = runBlocking<Unit> {
        full = true // the server would send everything, but this phone does not do so
        onWrite = { refused(400, "helper_failed", "It did not work.") }
        exits.choose("paris", api, ME, vpn)
        assertEquals("It did not work.", now.error)
        assertEquals(0, vpn.applied.get())
        assertEquals(TrafficMode.SPLIT, vpn.phone.value.traffic)

        // A device of the same name with another key: nothing is even sent.
        vpn.settings = config(false).replace("one=", "two=")
        exits.choose("paris", api, ME, vpn)
        assertEquals(1, writes.get())
        assertEquals(ParityExit.otherDevice(ME), now.error)
    }

    @Test
    fun `the sign-in ends halfway`() = runBlocking<Unit> {
        exits.load(api, ME, vpn)
        onWrite = { signedOut() }
        exits.choose("paris", api, ME, vpn)
        assertTrue(now.signedOut)
        assertFalse(now.changing)
        assertEquals("", now.lastKnownExit)

        // The change went through, and only then it ended: that is known, and shown.
        full = true
        vpn.phone.update { it.copy(traffic = TrafficMode.FULL) }
        onWrite = ::change
        onList = { signedOut() }
        exits.choose("paris", api, ME, vpn)
        assertTrue(now.signedOut)
        assertEquals("paris", now.lastKnownExit)
        assertNull(now.error)
        assertEquals("paris", now.snapshot?.exits?.get(ME))
    }

    @Test
    fun `the list stays when it can't be read after a change`() = runBlocking<Unit> {
        full = true
        vpn.phone.update { it.copy(traffic = TrafficMode.FULL) }
        exits.load(api, ME, vpn)
        onList = { gateway() }
        exits.choose("oslo", api, ME, vpn)
        assertEquals("oslo", now.snapshot?.exits?.get(ME))
        assertNotNull(now.snapshot?.device(ME))
        exits.choose("", api, ME, vpn)
        assertNull(now.snapshot?.exits?.get(ME))
        assertNull(now.error)
    }

    @Test
    fun `more traffic because the server says so is asked once`() = runBlocking<Unit> {
        exit = "paris"
        full = true
        exits.load(api, ME, vpn)
        assertEquals(true, now.pendingConfirm?.fromServer)
        assertEquals("Allow", now.pendingConfirm?.yes) // not "Choose paris": the server already has
        assertEquals(0, vpn.applied.get())
        exits.dismissConfirm()
        // A no to something the person chose is not a no, or a yes, to the server.
        assertFalse(exits.requestChange("oslo", ME, vpn))
        exits.dismissConfirm()
        exits.load(api, ME, vpn)
        assertNull(now.pendingConfirm)

        exit = "oslo"
        exits.load(api, ME, vpn)
        assertEquals("oslo", now.pendingConfirm?.node)
        exits.load(null, ME, vpn)
        assertNull(now.pendingConfirm)
        assertTrue(now.signedOut)
    }

    private companion object {
        const val ME = "pixel"

        fun config(all: Boolean) = "[Interface]\nPrivateKey = one=\nAddress = 10.8.0.2/32\n[Peer]\nAllowedIPs = " +
            (if (all) "0.0.0.0/0, ::/0" else "10.8.0.0/24") + "\n"
    }
}
