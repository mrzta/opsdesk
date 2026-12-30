package uk.devops.opsdesk

import android.content.Context
import android.content.SharedPreferences
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.core.content.edit
import java.security.GeneralSecurityException
import java.security.KeyStore
import java.security.ProviderException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * What the app remembers: the server with its certificate, who signed in there, and this phone's VPN settings. Those are
 * encrypted with a key that never leaves the phone's keystore. The password is never kept.
 */
class SessionStore(context: Context) {
    private val prefs = context.getSharedPreferences("server", Context.MODE_PRIVATE)

    init {
        if (prefs.contains("session")) prefs.edit { remove("session") } // the admin's sign-in, of versions before 4.5
    }

    /** Null for a WireGuard file. */
    val address: String? get() = prefs.getString("address", null)
    val server: Server? get() = address?.let { Server(it, prefs.getString("pin", null)) }
    val person: String? get() = prefs.getString("person", null)

    val vpnClient: String? get() = prefs.getString("vpn_client", null)
    val vpnSettings: String? get() = secret("vpn")

    /** Nothing in it is a secret: the key is the one of the VPN settings. */
    var directExit: DirectExit?
        get() = DirectExit.saved(prefs.getString("direct_exit", null))
        set(value) = prefs.edit { putString("direct_exit", value?.json()) }

    /** The server has answered with these settings: from then on the VPN stays on by itself. */
    var vpnWorked: Boolean
        get() = prefs.getBoolean("vpn_worked", true)
        set(value) = prefs.edit {
            putBoolean("vpn_worked", value)
            if (value) BEFORE.forEach(::remove)
        }

    /** On until it is switched off, also over a restart. */
    var vpnWanted: Boolean
        get() = prefs.getBoolean("vpn_on", false)
        set(value) = prefs.edit { putBoolean("vpn_on", value) }

    /** New settings for the device that this phone is. Throws [ApiError], and keeps what was there, when the phone's keystore fails. */
    fun saveVpn(client: String?, settings: String?) = save(client, settings, null) {}

    /**
     * These are of another device or server, so what worked until now is kept until they do. [fixed]: those settings with the server's address in place of
     * its name, looked up while they still worked.
     */
    fun saveOther(client: String, settings: String, server: Server?, person: String?, fixed: String? = null) = save(client, settings, fixed) { sealed ->
        val now = prefs.getString("vpn", null)
        if (now != null && vpnWorked) {
            putString("before_vpn", now)
            putString("before_client", vpnClient)
            putString("before_exit", prefs.getString("direct_exit", null))
            putBoolean("before_on", vpnWanted)
            putString("before_fixed", sealed)
            for (name in SERVER) putString("before_$name", prefs.getString(name, null))
        }
        putString("address", server?.address)
        putString("pin", server?.pin)
        putString("person", person)
    }

    private fun save(client: String?, settings: String?, other: String?, more: SharedPreferences.Editor.(other: String?) -> Unit) {
        val (sealed, too) = try {
            settings?.let(::seal) to other?.let(::seal)
        } catch (_: GeneralSecurityException) {
            throw ApiError(NOT_KEPT)
        } catch (_: ProviderException) {
            throw ApiError(NOT_KEPT)
        }
        prefs.edit {
            if (settings == null) (BEFORE + SERVER).forEach(::remove)
            more(too)
            putString("vpn_client", client)
            putString("vpn", sealed)
            putBoolean("vpn_on", false)
        }
    }

    /** What new settings replaced, until they work. */
    val hasBefore: Boolean get() = prefs.contains("before_vpn")
    val wasOnBefore: Boolean get() = hasBefore && prefs.getBoolean("before_on", false)
    val before: String? get() = secret("before_vpn")
    val beforeExit: DirectExit? get() = DirectExit.saved(prefs.getString("before_exit", null))

    /** The same without a name to look up; null: then only the person goes back to them. */
    val beforeFixed: String? get() = secret("before_fixed")

    fun onlyByHand() = prefs.edit { remove("before_fixed") }

    /** The new settings never worked: the ones before are back. Null when there were none, else whether that VPN was on. */
    fun vpnBack(): Boolean? {
        val settings = prefs.getString("before_vpn", null) ?: return null
        val on = prefs.getBoolean("before_on", false)
        prefs.edit {
            putString("vpn", settings)
            putString("vpn_client", prefs.getString("before_client", null))
            putString("direct_exit", prefs.getString("before_exit", null))
            for (name in SERVER) putString(name, prefs.getString("before_$name", null))
            putBoolean("vpn_worked", true)
            putBoolean("vpn_on", on)
            BEFORE.forEach(::remove)
        }
        return on
    }

    var updateChecked: Long
        get() = prefs.getLong("update_checked", 0)
        set(value) = prefs.edit { putLong("update_checked", value) }

    var updateFound: String?
        get() = prefs.getString("update_found", null)
        set(value) = prefs.edit { putString("update_found", value) }

    /** Since when the release page has [updateFound] with this file, by its web server's clock. */
    var updateSeen: Long
        get() = prefs.getLong("update_seen", 0)
        set(value) = prefs.edit { putLong("update_seen", value) }

    var updateSum: String?
        get() = prefs.getString("update_sum", null)
        set(value) = prefs.edit { putString("update_sum", value) }

    private fun secret(name: String): String? = try {
        prefs.getString(name, null)?.let(::open)
    } catch (_: GeneralSecurityException) {
        null // the key is gone: sign in again
    } catch (_: ProviderException) {
        null // the keystore itself fails: this is read when the app starts, and must not end it
    } catch (_: IllegalArgumentException) {
        null
    }

    @Synchronized
    private fun key(): SecretKey {
        val store = KeyStore.getInstance(KEYSTORE).apply { load(null) }
        (store.getKey(ALIAS, null) as SecretKey?)?.let { return it }
        val spec = KeyGenParameterSpec.Builder(
            ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        ).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE).apply { init(spec) }.generateKey()
    }

    private fun seal(text: String): String {
        val cipher = Cipher.getInstance(CIPHER).apply { init(Cipher.ENCRYPT_MODE, key()) }
        return Base64.encodeToString(cipher.iv + cipher.doFinal(text.toByteArray()), Base64.NO_WRAP)
    }

    private fun open(sealed: String): String {
        val bytes = Base64.decode(sealed, Base64.NO_WRAP)
        require(bytes.size > IV_BYTES)
        val cipher = Cipher.getInstance(CIPHER)
        cipher.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, bytes, 0, IV_BYTES))
        return String(cipher.doFinal(bytes, IV_BYTES, bytes.size - IV_BYTES))
    }

    private companion object {
        /** What new settings replaced, until they work. */
        val SERVER = listOf("address", "pin", "person")
        val BEFORE = listOf("before_vpn", "before_client", "before_exit", "before_on", "before_fixed") + SERVER.map { "before_$it" }
        const val KEYSTORE = "AndroidKeyStore"
        const val ALIAS = "session"
        const val CIPHER = "AES/GCM/NoPadding"
        const val IV_BYTES = 12
        const val NOT_KEPT = "This phone could not save the VPN settings. Restart the phone and try again."
    }
}
