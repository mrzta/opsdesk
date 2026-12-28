package uk.devops.opsdesk

import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PasskeyTest {
    private val host = "desk.example.org"
    private val origin = "https://desk.example.org:8443"
    private val challenge = PasskeyRules.encode(ByteArray(32) { it.toByte() })
    private val id = PasskeyRules.encode(ByteArray(32) { (200 + it).toByte() })

    private fun pair(): KeyPair =
        KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()

    private fun create() = JSONObject().put("do", "create").put("rp", host).put("challenge", challenge)
        .put("ids", JSONArray()).put("user", PasskeyRules.encode(byteArrayOf(1))).put("algorithms", JSONArray(listOf(-7, -257)))

    private fun get() = JSONObject().put("do", "get").put("rp", host).put("challenge", challenge).put("ids", JSONArray(listOf(id)))

    @Test
    fun `base64url has one form`() {
        val odd = byteArrayOf(-1, -2, -3, -4)
        assertEquals("__79_A", PasskeyRules.encode(odd))
        assertArrayEquals(odd, PasskeyRules.decode("__79_A", 1..4))
        for (bad in listOf("__79_A==", "//79/A", "__79_B", "a", "a b", "")) assertNull(bad, PasskeyRules.decode(bad, 1..64))
        assertNull(PasskeyRules.decode("__79_A", 1..3))
        assertNotEquals(PasskeyRules.newId(), PasskeyRules.newId())
        assertEquals(32, PasskeyRules.decode(PasskeyRules.newId(), 32..32)?.size)
    }

    @Test
    fun `client data holds the origin of the app`() {
        val made = JSONObject(String(PasskeyRules.clientData(true, challenge, origin)))
        assertEquals("webauthn.create", made.getString("type"))
        assertEquals(challenge, made.getString("challenge"))
        assertEquals(origin, made.getString("origin"))
        assertFalse(made.getBoolean("crossOrigin"))
        assertEquals("webauthn.get", JSONObject(String(PasskeyRules.clientData(false, challenge, origin))).getString("type"))
    }

    @Test
    fun `authenticator data for a use is the host the flags and the counter`() {
        val auth = PasskeyRules.used(host, 0x01020304)
        assertEquals(37, auth.size)
        assertArrayEquals(PasskeyRules.sha256(host.toByteArray()), auth.copyOfRange(0, 32))
        assertEquals(0x05, auth[32].toInt()) // UP and UV
        assertArrayEquals(byteArrayOf(1, 2, 3, 4), auth.copyOfRange(33, 37))
    }

    @Test
    fun `authenticator data for a new passkey holds its id and key`() {
        repeat(300) { // some of these coordinates begin with a zero, and half of them with a high bit
            val key = pair().public as ECPublicKey
            val auth = PasskeyRules.made(host, id, key)
            assertEquals(164, auth.size)
            assertEquals(0x45, auth[32].toInt()) // UP, UV and AT
            assertArrayEquals(ByteArray(4 + 16), auth.copyOfRange(33, 53))
            assertArrayEquals(byteArrayOf(0, 32), auth.copyOfRange(53, 55))
            assertEquals(id, PasskeyRules.encode(auth.copyOfRange(55, 87)))
            assertEquals("a5010203262001215820", hex(auth.copyOfRange(87, 97)))
            assertEquals(key.w.affineX, BigInteger(1, auth.copyOfRange(97, 129)))
            assertEquals("225820", hex(auth.copyOfRange(129, 132)))
            assertEquals(key.w.affineY, BigInteger(1, auth.copyOfRange(132, 164)))
        }
    }

    @Test
    fun `attestation is none around the authenticator data`() {
        val auth = PasskeyRules.made(host, id, pair().public as ECPublicKey)
        val all = PasskeyRules.attestation(auth)
        val head = "a3" + "63" + hex("fmt".toByteArray()) + "64" + hex("none".toByteArray()) +
            "67" + hex("attStmt".toByteArray()) + "a0" + "68" + hex("authData".toByteArray()) + "58a4"
        assertEquals(head, hex(all.copyOfRange(0, all.size - auth.size)))
        assertArrayEquals(auth, all.copyOfRange(all.size - auth.size, all.size))
    }

    @Test
    fun `a signature is DER over the authenticator data and the hash of the client data`() {
        val pair = pair()
        val client = PasskeyRules.clientData(false, challenge, origin)
        val auth = PasskeyRules.used(host, 7)
        val signature = Signature.getInstance("SHA256withECDSA").run {
            initSign(pair.private)
            update(PasskeyRules.signed(auth, client))
            sign()
        }
        assertEquals(0x30, signature[0].toInt()) // a DER sequence, not r and s side by side
        assertEquals(signature.size - 2, signature[1].toInt())
        assertArrayEquals(auth + PasskeyRules.sha256(client), PasskeyRules.signed(auth, client))
        assertTrue(PasskeyRules.verifies(pair.public, auth, client, signature))
        assertFalse(PasskeyRules.verifies(pair.public, PasskeyRules.used(host, 8), client, signature))
        assertFalse(PasskeyRules.verifies(pair.public, auth, PasskeyRules.clientData(false, challenge, "https://evil.example.org"), signature))
        assertFalse(PasskeyRules.verifies(pair().public, auth, client, signature))
        assertFalse(PasskeyRules.verifies(pair.public, auth, client, ByteArray(5)))
    }

    @Test
    fun `the answers hold what the page needs`() {
        val key = pair().public
        val auth = PasskeyRules.made(host, id, key as ECPublicKey)
        val made = JSONObject(PasskeyReply.made(id, byteArrayOf(1), auth, key))
        assertEquals(setOf("id", "client", "auth", "key", "attestation"), made.keys().asSequence().toSet())
        assertArrayEquals(key.encoded, PasskeyRules.decode(made.getString("key"), 1..200))
        val used = JSONObject(PasskeyReply.used(Passkey(origin, id, "AQ", 3, 0), byteArrayOf(1), byteArrayOf(2), byteArrayOf(3)))
        assertEquals("AQ", used.getString("user"))
        assertEquals("Aw", used.getString("signature"))
        assertEquals("NotAllowedError", JSONObject(PasskeyReply.no(PasskeyReply.NOT_ALLOWED)).getString("error"))
    }

    @Test
    fun `requests are read only in their one form`() {
        val make = PasskeyAsk.parse(create().toString())
        assertNotNull(make)
        assertTrue(make!!.make)
        assertEquals("AQ", make.user)
        assertEquals(listOf(id), PasskeyAsk.parse(get().toString())?.ids)
        val bad = listOf(
            create().put("origin", origin), // the page does not say where it is
            create().put("do", "sign"),
            create().put("challenge", "AAAA"),
            create().put("challenge", "\",\"origin\":\"https://evil.example.org"),
            create().put("user", ""),
            create().put("user", PasskeyRules.encode(ByteArray(65))),
            create().put("rp", 5),
            create().put("algorithms", "-7"),
            create().apply { remove("ids") },
            get().put("user", "AQ"),
            get().put("ids", JSONArray(List(21) { id })),
            get().put("ids", JSONArray(listOf(5))),
            get().put("ids", JSONArray(listOf("not one!"))),
            get().put("rp", "x".repeat(40_000)),
        )
        for (one in bad) assertNull(one.toString().take(200), PasskeyAsk.parse(one.toString()))
        for (text in listOf("", "null", "[]", "{", "\"get\"")) assertNull(text, PasskeyAsk.parse(text))
    }

    @Test
    fun `another site and another kind of key are refused`() {
        fun refusal(o: JSONObject) = PasskeyAsk.parse(o.toString())!!.refusal(host)
        assertNull(refusal(create()))
        assertNull(refusal(get()))
        assertNull(refusal(get().put("rp", ""))) // left out: the page's own
        for (rp in listOf("evil.example.org", "example.org", "org", "desk.example.org.", "DESK.example.org", "a.desk.example.org")) {
            assertEquals(rp, PasskeyReply.SECURITY, refusal(get().put("rp", rp)))
            assertEquals(rp, PasskeyReply.SECURITY, refusal(create().put("rp", rp)))
        }
        assertEquals(PasskeyReply.NOT_SUPPORTED, refusal(create().put("algorithms", JSONArray(listOf(-257, "-7")))))
    }

    @Test
    fun `passkeys need https a name and a certificate Android trusts`() {
        assertEquals(host, PasskeyRules.host(origin))
        for (bad in listOf("http://desk.example.org", "https://10.8.0.1", "https://10.8.0.1:8443", "https://[fd00::1]", "https://", "no address")) {
            assertNull(bad, PasskeyRules.host(bad))
            assertNotNull(bad, PasskeyRules.why(bad, null, 36))
        }
        assertNull(PasskeyRules.why(origin, null, 28))
        assertNotNull(PasskeyRules.why(origin, null, 27))
        assertNotNull(PasskeyRules.why(origin, "ab".repeat(32), 36))
    }

    @Test
    fun `only a passkey the server surely does not know is an orphan`() {
        val key = Passkey(origin, id, "AQ", 0, madeMs = 1_000_000)
        assertFalse(PasskeyRules.orphan(key, setOf(id), Long.MAX_VALUE))
        assertFalse("the clock was set back", PasskeyRules.orphan(key, emptySet(), 1))
        assertFalse(PasskeyRules.orphan(key, emptySet(), 1_000_000 + PasskeyRules.SETTLED_MS - 1))
        assertTrue(PasskeyRules.orphan(key, emptySet(), 1_000_000 + PasskeyRules.SETTLED_MS))
        assertNull(PasskeyServer.parse(JSONObject()))
        val view = JSONObject().put("passkeys", JSONArray(listOf(JSONObject().put("id", id)))).put("passkeys_why", "").put("passkeys_at", origin)
        assertEquals(setOf(id), PasskeyServer.parse(view)?.ids)
        assertEquals(origin, PasskeyServer.parse(view)?.at)
        assertEquals("", PasskeyServer.parse(view.put("passkeys_why", "No name."))?.at)
        assertNull(PasskeyServer.parse(view.put("passkeys", JSONArray(listOf(5)))))
    }

    @Test
    fun `the reason in the page can't break out of its script`() {
        val script = PasskeyPage.off("a\"; alert(1); \"</script>")
        assertFalse(script.contains("a\"; alert"))
        assertFalse(script.contains("</script>"))
    }

    private fun hex(bytes: ByteArray) = bytes.joinToString("") { "%02x".format(it) }
}
