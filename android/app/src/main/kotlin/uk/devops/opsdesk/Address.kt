package uk.devops.opsdesk

import java.net.URI
import java.net.URISyntaxException

/** The server's address as a person types it, turned into "https://host:port". */
object Address {
    const val DEFAULT_PORT = 8090

    /** Null when it can't be an OpsDesk address. Plain http is refused: the password would be readable. */
    fun normalize(typed: String): String? {
        val text = typed.trim()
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
