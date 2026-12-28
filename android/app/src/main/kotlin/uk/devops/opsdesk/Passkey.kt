package uk.devops.opsdesk

import java.net.URI
import java.net.URISyntaxException
import java.security.GeneralSecurityException
import java.security.MessageDigest
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.util.Base64
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject

/** The passkey of this phone, without its key: that stays in Android's key store under [alias]. Nothing here is secret. */
data class Passkey(val server: String, val id: String, val user: String, val count: Long, val madeMs: Long) {
    val alias: String get() = PasskeyRules.ALIAS + id
}

/**
 * One request of the page, as far as it is believed. The page does not get to say who it is: the origin and the
 * server's name come from the app.
 */
class PasskeyAsk private constructor(
    val make: Boolean,
    private val rp: String,
    val challenge: String,
    val user: String,
    private val algorithms: List<Int>,
    /** To make one: those that must not be here already. To use one: those the server accepts, or none for any. */
    val ids: List<String>,
) {
    /** The name of the error for the page, or null to go on. */
    fun refusal(host: String): String? = when {
        rp.isNotEmpty() && rp != host -> PasskeyReply.SECURITY
        make && PasskeyRules.ES256 !in algorithms -> PasskeyReply.NOT_SUPPORTED
        else -> null
    }

    companion object {
        private const val MAX_MESSAGE = 32 * 1024
        private const val MAX_IDS = 20
        private const val MAX_ID = 1023
        private const val MAX_USER = 64

        /** Null when anything is missing, too much or not in the one right form. */
        fun parse(raw: String): PasskeyAsk? {
            if (raw.length > MAX_MESSAGE) return null
            val o = try {
                JSONObject(raw)
            } catch (_: JSONException) {
                return null
            }
            val make = when (o.opt("do")) {
                "create" -> true
                "get" -> false
                else -> return null
            }
            val names = if (make) setOf("do", "rp", "challenge", "ids", "user", "algorithms") else setOf("do", "rp", "challenge", "ids")
            if (o.keys().asSequence().toSet() != names) return null
            val rp = o.opt("rp") as? String ?: return null
            val challenge = (o.opt("challenge") as? String)?.takeIf { PasskeyRules.decode(it, 16..1024) != null } ?: return null
            val ids = list(o, "ids") ?: return null
            if (ids.size > MAX_IDS || ids.any { it !is String || PasskeyRules.decode(it, 1..MAX_ID) == null }) return null
            val user = if (make) (o.opt("user") as? String)?.takeIf { PasskeyRules.decode(it, 1..MAX_USER) != null } ?: return null else ""
            val algorithms = if (make) list(o, "algorithms") ?: return null else emptyList()
            return PasskeyAsk(make, rp, challenge, user, algorithms.filterIsInstance<Int>(), ids.filterIsInstance<String>())
        }

        private fun list(o: JSONObject, name: String): List<Any>? =
            (o.opt(name) as? JSONArray)?.let { a -> (0 until a.length()).map { a.get(it) } }
    }
}

/** The answers to the page: the name of a DOMException, or what the browser's own objects hold. */
object PasskeyReply {
    const val NOT_ALLOWED = "NotAllowedError"
    const val INVALID_STATE = "InvalidStateError"
    const val NOT_SUPPORTED = "NotSupportedError"
    const val SECURITY = "SecurityError"

    fun no(name: String): String = JSONObject().put("error", name).toString()

    fun made(id: String, client: ByteArray, auth: ByteArray, key: PublicKey): String = JSONObject()
        .put("id", id)
        .put("client", PasskeyRules.encode(client))
        .put("auth", PasskeyRules.encode(auth))
        .put("key", PasskeyRules.encode(key.encoded))
        .put("attestation", PasskeyRules.encode(PasskeyRules.attestation(auth)))
        .toString()

    fun used(key: Passkey, client: ByteArray, auth: ByteArray, signature: ByteArray): String = JSONObject()
        .put("id", key.id)
        .put("client", PasskeyRules.encode(client))
        .put("auth", PasskeyRules.encode(auth))
        .put("signature", PasskeyRules.encode(signature))
        .put("user", key.user)
        .toString()
}

/** What the server says about passkeys: the address they work at, or empty, and those it knows. */
class PasskeyServer(val at: String, val ids: Set<String>) {
    companion object {
        /** From the operation security.view; null when it can't be read, which is not the same as none. */
        fun parse(view: JSONObject): PasskeyServer? {
            val rows = view.optJSONArray("passkeys") ?: return null
            val ids = (0 until rows.length()).map { rows.optJSONObject(it)?.opt("id") as? String ?: return null }
            val why = view.opt("passkeys_why") as? String ?: return null
            return PasskeyServer(if (why.isEmpty()) view.optString("passkeys_at") else "", ids.toSet())
        }
    }
}

/** WebAuthn as the server's internal/passkey checks it. No Android in here, so all of it is tested. */
object PasskeyRules {
    const val ALIAS = "passkey-"
    const val ES256 = -7
    const val USED = 0x05 // the person was there (UP) and was recognised (UV)
    const val MADE = 0x45 // and a new key follows (AT)

    /** The server keeps a request for 5 minutes: a passkey it does not know after 10 was never added. */
    const val SETTLED_MS = 600_000L

    private const val ANDROID_9 = 28
    private const val PART = 32
    private val NAME = Regex("""[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?=[a-z0-9-]*[a-z])[a-z0-9-]+""")

    /** The server's name, which a passkey is made for; null for an IP address and for anything but https. */
    fun host(address: String): String? {
        val uri = try {
            URI(address)
        } catch (_: URISyntaxException) {
            return null
        }
        return uri.host?.takeIf { uri.scheme == "https" && NAME.matches(it) }
    }

    /** Why there are no passkeys with this server on this phone, or null when there can be. */
    fun why(address: String, pin: String?, android: Int): String? = when {
        android < ANDROID_9 -> "Passkeys need Android 9 or newer."
        host(address) == null -> "Passkeys need a server address with a name, not an IP address."
        pin != null -> "Passkeys need a certificate that Android trusts by itself, for example from Let's Encrypt. " +
            "You accepted this server's certificate by hand."
        else -> null
    }

    /** Known to be gone from the server, and not one that is just being added. */
    fun orphan(key: Passkey, known: Set<String>, nowMs: Long): Boolean =
        key.id !in known && nowMs - key.madeMs >= SETTLED_MS

    fun newId(): String = encode(ByteArray(PART).also { SecureRandom().nextBytes(it) })

    fun encode(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    /** Base64url in its one right form, and of a size in [sizes]; else null. */
    fun decode(text: String, sizes: IntRange): ByteArray? {
        val bytes = try {
            Base64.getUrlDecoder().decode(text)
        } catch (_: IllegalArgumentException) {
            return null
        }
        return bytes.takeIf { it.size in sizes && encode(it) == text }
    }

    fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)

    /** Written here and never by the page. [challenge] has been through [decode], and [origin] through [host]: nothing to escape. */
    fun clientData(make: Boolean, challenge: String, origin: String): ByteArray {
        val type = if (make) "webauthn.create" else "webauthn.get"
        return """{"type":"$type","challenge":"$challenge","origin":"$origin","crossOrigin":false}""".toByteArray()
    }

    fun used(host: String, count: Long): ByteArray = head(host, USED, count)

    fun made(host: String, id: String, key: ECPublicKey): ByteArray {
        val raw = Base64.getUrlDecoder().decode(id)
        val size = byteArrayOf((raw.size shr 8).toByte(), raw.size.toByte())
        return head(host, MADE, 0) + ByteArray(16) + size + raw + cose(key) // 16 zeros: no maker is named
    }

    private fun head(host: String, flags: Int, count: Long): ByteArray =
        sha256(host.toByteArray()) + flags.toByte() + ByteArray(4) { (count shr (24 - 8 * it)).toByte() }

    /** CBOR {1: 2, 3: -7, -1: 1, -2: x, -3: y}: an EC key on P-256 for ES256. */
    private fun cose(key: ECPublicKey): ByteArray =
        bytes(0xA5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, PART) + part(key.w.affineX.toByteArray()) +
            bytes(0x22, 0x58, PART) + part(key.w.affineY.toByteArray())

    /** A number as 32 bytes: Java leaves zeros in front out, and puts one there for the sign. */
    private fun part(number: ByteArray): ByteArray = ByteArray(PART) { number.getOrElse(number.size - PART + it) { 0 } }

    /** CBOR {"fmt": "none", "attStmt": {}, "authData": [auth]}; with an id of 32 bytes that is always 164 long. */
    fun attestation(auth: ByteArray): ByteArray = bytes(0xA3, 0x63) + "fmt".toByteArray() + bytes(0x64) + "none".toByteArray() +
        bytes(0x67) + "attStmt".toByteArray() + bytes(0xA0, 0x68) + "authData".toByteArray() + bytes(0x58, auth.size) + auth

    private fun bytes(vararg values: Int) = ByteArray(values.size) { values[it].toByte() }

    /** What a passkey signs. */
    fun signed(auth: ByteArray, client: ByteArray): ByteArray = auth + sha256(client)

    /** The check the server does, done here once for a new key. */
    fun verifies(key: PublicKey, auth: ByteArray, client: ByteArray, signature: ByteArray): Boolean = try {
        Signature.getInstance("SHA256withECDSA").run {
            initVerify(key)
            update(signed(auth, client))
            verify(signature)
        }
    } catch (_: GeneralSecurityException) {
        false
    }
}

/** The scripts that run before the page's own. */
object PasskeyPage {
    /** Where passkeys can't work the page sees a browser without them; [why] is for its Settings. */
    fun off(why: String): String = """
        (() => {
          Object.defineProperty(window, "PublicKeyCredential", { value: undefined });
          Object.defineProperty(window, "opsdeskNoPasskeys", { value: ${JSONObject.quote(why)} });
        })();
    """.trimIndent()

    /**
     * What a browser gives a page for passkeys, as far as the screens use it. The way to the app is taken off the
     * window before the page's own scripts run, so they can only come through here: one request at a time, and one
     * for each real tap. The app answers every message exactly once.
     */
    val SCRIPT = """
        (() => {
          const host = window.opsdeskPasskey;
          delete window.opsdeskPasskey;
          if (!host || window !== window.top || !location.pathname.startsWith("/desktop/")) return;
          const send = host.postMessage.bind(host), now = performance.now.bind(performance);
          const TAP_MS = 15000;
          let tapped = -Infinity, waiting = null;
          addEventListener("click", (e) => { if (e.isTrusted) tapped = now(); }, true);
          addEventListener("keydown", (e) => { if (e.isTrusted && (e.key === "Enter" || e.key === " ")) tapped = now(); }, true);

          const text = (from) => {
            const all = ArrayBuffer.isView(from) ? new Uint8Array(from.buffer, from.byteOffset, from.byteLength) : new Uint8Array(from);
            let out = "";
            for (const one of all) out += String.fromCharCode(one);
            return btoa(out).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
          };
          const bytes = (from) =>
            Uint8Array.from(atob(from.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0)).buffer;

          host.addEventListener("message", (e) => {
            if (!waiting) return;
            const { done, fail } = waiting;
            waiting = null;
            const answer = JSON.parse(e.data);
            if (answer.error) fail(new DOMException("The passkey was not used.", answer.error));
            else done(answer);
          });
          const ask = (what) => new Promise((done, fail) => {
            if (waiting || now() - tapped > TAP_MS) {
              fail(new DOMException("Only one at a time, after a tap.", "NotAllowedError"));
              return;
            }
            tapped = -Infinity;
            waiting = { done, fail };
            send(JSON.stringify(what));
          });

          const own = {};
          class PublicKeyCredential {
            constructor(key, id, response) {
              if (key !== own) throw new TypeError("Illegal constructor");
              Object.assign(this, { id, rawId: bytes(id), type: "public-key", authenticatorAttachment: "platform", response });
            }
            getClientExtensionResults() { return {}; }
            static async isUserVerifyingPlatformAuthenticatorAvailable() { return true; }
            static async isConditionalMediationAvailable() { return false; }
          }
          const wanted = (options) => {
            if (!options?.publicKey || options.mediation === "conditional" || options.mediation === "silent") {
              throw new DOMException("Only passkeys, after a tap.", "NotSupportedError");
            }
            return options.publicKey;
          };
          const ids = (list) => [...(list ?? [])].map((one) => text(one.id));

          const create = async (options) => {
            const o = wanted(options);
            const made = await ask({
              do: "create",
              rp: String(o.rp.id ?? ""),
              challenge: text(o.challenge),
              ids: ids(o.excludeCredentials),
              user: text(o.user.id),
              algorithms: [...o.pubKeyCredParams].filter((one) => one.type === "public-key").map((one) => one.alg),
            });
            return new PublicKeyCredential(own, made.id, {
              clientDataJSON: bytes(made.client),
              attestationObject: bytes(made.attestation),
              getAuthenticatorData: () => bytes(made.auth),
              getPublicKey: () => bytes(made.key),
              getPublicKeyAlgorithm: () => -7,
              getTransports: () => ["internal"],
            });
          };
          const get = async (options) => {
            const o = wanted(options);
            const used = await ask({ do: "get", rp: String(o.rpId ?? ""), challenge: text(o.challenge), ids: ids(o.allowCredentials) });
            return new PublicKeyCredential(own, used.id, {
              clientDataJSON: bytes(used.client),
              authenticatorData: bytes(used.auth),
              signature: bytes(used.signature),
              userHandle: bytes(used.user),
            });
          };

          Object.defineProperty(window, "PublicKeyCredential", { value: PublicKeyCredential });
          Object.defineProperty(navigator, "credentials", {
            value: Object.freeze({ create, get, preventSilentAccess: async () => {} }),
          });
        })();
    """.trimIndent()
}
