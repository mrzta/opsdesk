package uk.devops.opsdesk

import com.wireguard.crypto.Key
import com.wireguard.crypto.KeyPair
import java.net.InetAddress
import java.util.Base64
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import okhttp3.tls.HandshakeCertificates
import okhttp3.tls.HeldCertificate
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** The public half of the key in these settings. */
internal fun ownKey(settings: String): String =
    KeyPair(Key.fromBase64(settings.lines().single { it.startsWith("PrivateKey = ") }.substringAfter(" = "))).publicKey.toBase64()

class PersonTest {
    @Test
    fun `the phone puts its own key into the settings`() {
        val own = KeyPair()
        val line = "PrivateKey = ${own.privateKey.toBase64()}"
        assertEquals("[Interface]\n$line\nAddress = 10.8.0.2/24\n\n[Peer]\n", Person.withKey("[Interface]\nAddress = 10.8.0.2/24\n\n[Peer]\n", own))
        for (kept in listOf("", "[Interface]\nAddress = 10.8.0.2/24\nprivatekey=ITS\n")) assertEquals(kept, Person.withKey(kept, own)) // the second is an older server
    }

    private val text = Base64.getEncoder()::encodeToString

    /** The same as in internal/people/vector_test.go of the server and desktop/internal/core/person_test.go. */
    @Test
    fun `the proof is the server's`() {
        val h = Person.Hello("00112233445566778899aabbccddeeff", "AAECAwQFBgcICQoLDA0ODw==", 100_000, "c2VydmVyLW5vbmNl")
        val (proof, want) = Person.prove(" Anna ", "abcd-efgh jkmn-pqrs", "app-nonce-0123456789", h, "trusted")
        assertEquals("RjmPZ2DGygQNznq2pg1MkfgHiKRuSFWOAs4q9OKGcdo=", text(proof))
        assertEquals("L/BU8VMYpmfLk1+Swyw+uqpdHdNh10UNyNYt7kr2tAk=", text(want))
        assertThrows(ApiError::class.java) { Person.prove("anna", "x", "n", Person.Hello("1", h.salt, 1000, "n"), "trusted") }
    }

    @Test
    fun `signing in`() {
        val held = HeldCertificate.Builder().commonName("opsdesk").build()
        val pin = Tls.fingerprint(held.certificate)
        val sent = StringBuilder()
        var asked = JSONObject()
        var instead: MockResponse? = null
        val server = MockWebServer()
        server.useHttps(HandshakeCertificates.Builder().heldCertificate(held).build().sslSocketFactory(), false)
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                val body = request.body.readUtf8()
                sent.append(body)
                if (request.path == "/api/v1/people/hello") {
                    asked = JSONObject(body)
                    return MockResponse().setBody("""{"ok":true,"result":{"id":"1","salt":"AAECAwQFBgcICQoLDA0ODw==","rounds":100000,"nonce":"n"}}""")
                }
                val hello = Person.Hello("1", "AAECAwQFBgcICQoLDA0ODw==", 100_000, "n")
                val want = text(Person.prove("anna", "ABCD", asked.getString("nonce"), hello, asked.getString("bound")).second)
                return instead ?: MockResponse().setBody("""{"ok":true,"result":{"device":"pixel","config":"[Interface]","proof":"$want"}}""")
            }
        }
        server.start(InetAddress.getByName("127.0.0.1"), 0)
        try {
            val api = Api("https://127.0.0.1:${server.port}", pin)
            val got = Person.signIn(api, "Anna", "ab-cd", "Pixel", "android-id")
            assertEquals(listOf("anna", "pixel"), listOf(got.person, got.device))
            assertTrue("the private key stays here", ownKey(got.settings) in sent && got.settings.lines().size == 2 && got.settings.substringAfter(" = ") !in sent)
            assertEquals(Server(api.base, pin), got.server)
            assertEquals(pin.replace(":", "").lowercase(), asked.getString("bound"))
            assertFalse("abcd" in sent.toString().lowercase() || "android-id" in sent)

            for ((answer, says) in listOf(
                MockResponse().setResponseCode(403).setBody("""{"ok":false,"error":{"code":"wrong_login","message":"Wrong name or password."}}""") to "Wrong name",
                MockResponse().setResponseCode(401).setBody("""{"ok":false,"error":{"message":"Sign in."}}""") to "older than the app",
                MockResponse().setBody("""{"ok":true,"result":{"config":"[Interface]","proof":"AAAA"}}""") to "posing",
            )) {
                instead = answer
                val said = assertThrows(ApiError::class.java) { Person.signIn(api, "anna", "abcd", "Pixel", "x") }.message.orEmpty()
                assertTrue(said, says in said)
            }
        } finally {
            server.shutdown()
        }
    }
}
