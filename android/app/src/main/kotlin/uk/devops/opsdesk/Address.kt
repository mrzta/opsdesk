package uk.devops.opsdesk

import java.net.URI
import java.net.URISyntaxException
import java.security.MessageDigest

/** The server's address as a person types it, turned into "https://host:port". */
object Address {
    const val DEFAULT_PORT = 8090

    /** The link that a new server's installer shows. A terminal can break it into lines. */
    private fun clean(typed: String) = if ("/setup?token=" in typed) typed.filterNot(Char::isWhitespace) else typed.trim()

    /**
     * The SHA-256 of the server's own certificate, from what follows the # in that link: "cert=" and the fingerprint, or the
     * code with this device's VPN (desktop/internal/vpn/wire/code.go), where it comes after three keys. Null: none.
     */
    fun certificate(typed: String): String? {
        val after = clean(typed).takeIf { "/setup?token=" in it }?.substringAfter('#', "").orEmpty()
        val hex = if (after.startsWith("cert=")) after.removePrefix("cert=") else base32(after.removePrefix("OPSDESK1"))?.let { code ->
            val body = code.dropLast(SUM)
            val sum = MessageDigest.getInstance("SHA-256").digest(body.toByteArray()).take(SUM)
            body.takeIf { it.size > KEYS + CERT && sum == code.takeLast(SUM) }?.subList(KEYS, KEYS + CERT)?.joinToString("") { "%02x".format(it) }
        }.orEmpty()
        return hex.uppercase().takeIf { Regex("[0-9A-F]{64}").matches(it) }?.chunked(2)?.joinToString(":")
    }

    private fun base32(text: String): List<Byte>? {
        val out = mutableListOf<Byte>()
        var bits = 0
        var held = 0
        for (c in text.uppercase()) {
            val v = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(c)
            if (v < 0) return null
            bits = (bits shl 5 or v) and 0xFFFF
            held += 5
            if (held >= 8) {
                held -= 8
                out += (bits shr held).toByte()
            }
        }
        return out
    }

    private const val SUM = 4
    private const val KEYS = 3 * 32
    private const val CERT = 32

    /** Where to look: an https address without a port can also mean OpsDesk's own. Empty when it can't be an address. */
    fun candidates(typed: String): List<String> {
        val address = normalize(typed) ?: return emptyList()
        val open = "://" in typed && Regex(""":\d+$""") !in address && ":443" !in typed
        return if (open) listOf(address, "$address:$DEFAULT_PORT") else listOf(address)
    }

    /** Null when it can't be an OpsDesk address. Plain http is refused: the password would be readable. */
    fun normalize(typed: String): String? {
        val text = clean(typed)
        if (text.isEmpty() || text.any { it.isWhitespace() }) return null
        val hasScheme = "://" in text
        val uri = try {
            URI(if (hasScheme) text else "https://$text")
        } catch (_: URISyntaxException) {
            return null
        }
        if (!uri.scheme.equals("https", ignoreCase = true)) return null
        val host = uri.host ?: return null
        if (uri.userInfo != null) return null
        // A pasted link says where it goes; a bare name means OpsDesk's own port.
        val port = if (uri.port != -1) uri.port else if (hasScheme) 443 else DEFAULT_PORT
        if (port !in 1..65535) return null
        return "https://${host.lowercase()}" + if (port == 443) "" else ":$port"
    }

    /** The origin of a redirect, or null when it stays on [base]. */
    fun movedTo(base: String, location: String): String? {
        val target = try {
            URI(base).resolve(location)
        } catch (_: IllegalArgumentException) {
            return null
        } catch (_: URISyntaxException) {
            return null
        }
        val origin = normalize("${target.scheme}://${target.rawAuthority}") ?: return null
        return origin.takeIf { it != base }
    }
}
