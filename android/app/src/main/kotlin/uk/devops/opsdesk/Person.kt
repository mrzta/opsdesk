package uk.devops.opsdesk

import android.annotation.SuppressLint
import android.content.Context
import android.os.Build
import android.provider.Settings
import com.wireguard.crypto.KeyPair
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Mac
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec
import org.json.JSONObject

data class Server(val address: String, val pin: String?)

/** What a sign-in gives: a device on that server for this phone. The link of a device gives it without a person. */
class SignedIn(val server: Server, val person: String?, val device: String, val settings: String)

/**
 * Signing in with the name and the password that the person who runs the server gave. The password is never sent: phone and
 * server each prove that they know it, and both proofs cover the certificate that this phone sees. So nobody can sit in between,
 * although a new server's certificate is trusted by no one. The same as desktop/internal/core/person.go; the server's side, and
 * why this holds, is in internal/people/people.go.
 */
object Person {
    class Hello(val id: String, val salt: String, val rounds: Int, val nonce: String)

    private const val OLDER = "This server is older than the app and knows no names and passwords yet. Update it first, on its web page."
    private const val POSING = "The server at this address does not know your password, so nothing was used. Someone may be posing as your server."
    private val ROUNDS = 100_000..1_000_000

    fun name(typed: String): String = typed.trim().lowercase()

    /** This phone's proof, and the one that the server has to give. */
    fun prove(name: String, password: String, nonce: String, h: Hello, bound: String): Pair<ByteArray, ByteArray> {
        val salt = try {
            Base64.getDecoder().decode(h.salt)
        } catch (_: IllegalArgumentException) {
            ByteArray(0)
        }
        if (salt.size < 16 || h.rounds !in ROUNDS) throw ApiError(OLDER)
        val clean = password.filterNot { it == '-' || it.isWhitespace() }.uppercase()
        val salted = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(PBEKeySpec(clean.toCharArray(), salt, h.rounds, 256)).encoded
        val client = mac(salted, "Client Key")
        val text = listOf("opsdesk-login-1", name(name), nonce, h.id, h.salt, "${h.rounds}", h.nonce, bound).joinToString("\n")
        val over = mac(sha256(client), text)
        return ByteArray(client.size) { (client[it].toInt() xor over[it].toInt()).toByte() } to mac(mac(salted, "Server Key"), text)
    }

    private fun mac(key: ByteArray, text: String): ByteArray =
        Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(key, "HmacSHA256")) }.doFinal(text.toByteArray())

    private fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)

    private fun hex(data: ByteArray): String = data.joinToString("") { "%02x".format(it) }

    /** What the server knows this phone by, so that [who] gets the same device back. It is another one for each person. */
    fun machineOf(who: String, machine: String): String = hex(sha256("opsdesk-device\n$who\n$machine".toByteArray()).copyOf(16))

    /** The settings that the server gave, with this phone's own key. A server from before that made the key itself, and then it is in there. */
    fun withKey(settings: String, own: KeyPair): String {
        val lines = settings.split("\n")
        val names = lines.map { it.substringBefore('=').trim().lowercase() }
        val at = names.indexOf("[interface]")
        if (at < 0 || "privatekey" in names) return settings
        return (lines.take(at + 1) + "PrivateKey = ${own.privateKey.toBase64()}" + lines.drop(at + 1)).joinToString("\n")
    }

    /** Blocks. [machine] is always the same for this phone; only a hash of it is sent. */
    fun signIn(api: Api, name: String, password: String, device: String, machine: String): SignedIn {
        val bound = api.pin?.replace(":", "")?.lowercase() ?: "trusted"
        val who = name(name)
        val nonce = hex(ByteArray(24).also(SecureRandom()::nextBytes))
        val own = KeyPair() // made here, and only its public half is sent
        val got = try {
            val o = api.post("/api/v1/people/hello", JSONObject().put("name", who).put("nonce", nonce).put("bound", bound))
            val hello = Hello(o.optString("id"), o.optString("salt"), o.optInt("rounds"), o.optString("nonce"))
            val (proof, want) = prove(who, password, nonce, hello, bound)
            val sent = JSONObject().put("name", who).put("id", hello.id).put("proof", Base64.getEncoder().encodeToString(proof)).put("device", device)
                .put("machine", machineOf(who, machine)).put("key", own.publicKey.toBase64())
            api.post("/api/v1/people/login", sent).also {
                val known = try {
                    Base64.getDecoder().decode(it.optString("proof"))
                } catch (_: IllegalArgumentException) {
                    ByteArray(0)
                }
                if (!MessageDigest.isEqual(known, want)) throw ApiError(POSING)
            }
        } catch (_: SignedOut) {
            throw ApiError(OLDER)
        } catch (e: ApiError) {
            throw if (e.code == "not_found") ApiError(OLDER) else e
        }
        return SignedIn(Server(api.base, api.pin), who, got.optString("device"), withKey(got.optString("config"), own))
    }

    /** What the owner calls this phone, for the list of devices on the server. */
    fun phoneName(context: Context): String =
        Settings.Global.getString(context.contentResolver, "device_name")?.takeIf { it.isNotBlank() } ?: Build.MODEL

    @SuppressLint("HardwareIds") // the server gives this phone its own device back when the app is installed again
    fun machine(context: Context): String = Settings.Secure.getString(context.contentResolver, Settings.Secure.ANDROID_ID).orEmpty()
}
