package uk.devops.opsdesk

import android.content.Context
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
 * What the app remembers: the server, the certificate accepted for it, the session cookie and this phone's
 * VPN settings. The last two are encrypted with a key that never leaves the phone's keystore. The password
 * is never kept.
 */
class SessionStore(private val context: Context) {
    private val prefs = context.getSharedPreferences("server", Context.MODE_PRIVATE)

    val address: String? get() = prefs.getString("address", null)
    val pin: String? get() = prefs.getString("pin", null)

    fun saveServer(address: String?, pin: String?) = prefs.edit {
        putString("address", address)
        putString("pin", pin)
    }

    var cookie: String?
        get() = secret("session")
        set(value) {
            val sealed = try {
                value?.let(::seal)
            } catch (_: GeneralSecurityException) {
                notKept() // and the old one goes: it is not this session
            } catch (_: ProviderException) {
                notKept()
            }
            prefs.edit { putString("session", sealed) }
        }

    val vpnClient: String? get() = prefs.getString("vpn_client", null)
    val vpnSettings: String? get() = secret("vpn")

    /** Nothing in it is a secret: the key is the one of the VPN settings. */
    var directExit: DirectExit?
        get() = DirectExit.saved(prefs.getString("direct_exit", null))
        set(value) = prefs.edit { putString("direct_exit", value?.json()) }

    /** The server has answered with these settings: from then on the VPN stays on by itself. */
    var vpnWorked: Boolean
        get() = prefs.getBoolean("vpn_worked", true)
        set(value) = prefs.edit { putBoolean("vpn_worked", value) }

    /** On until it is switched off, also over a restart. */
    var vpnWanted: Boolean
        get() = prefs.getBoolean("vpn_on", false)
        set(value) = prefs.edit { putBoolean("vpn_on", value) }

    /** Throws [ApiError], and keeps what was there, when the phone's keystore fails. */
    fun saveVpn(client: String?, settings: String?) {
        val sealed = try {
            settings?.let(::seal)
        } catch (_: GeneralSecurityException) {
            throw ApiError(NOT_KEPT)
        } catch (_: ProviderException) {
            throw ApiError(NOT_KEPT)
        }
        prefs.edit {
            putString("vpn_client", client)
            putString("vpn", sealed)
            putBoolean("vpn_on", false)
        }
    }

    var updateChecked: Long
        get() = prefs.getLong("update_checked", 0)
        set(value) = prefs.edit { putLong("update_checked", value) }

    var updateFound: String?
        get() = prefs.getString("update_found", null)
        set(value) = prefs.edit { putString("update_found", value) }

    private fun secret(name: String): String? = try {
        prefs.getString(name, null)?.let(::open)
    } catch (_: GeneralSecurityException) {
        null // the key is gone: sign in or set up again
    } catch (_: ProviderException) {
        null // the keystore itself fails: this is read when the app starts, and must not end it
    } catch (_: IllegalArgumentException) {
        null
    }

    private fun notKept(): String? {
        context.app.log.error("sign-in", "The phone could not save the sign-in")
        return null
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
        const val KEYSTORE = "AndroidKeyStore"
        const val ALIAS = "session"
        const val CIPHER = "AES/GCM/NoPadding"
        const val IV_BYTES = 12
        const val NOT_KEPT = "This phone could not save the VPN settings. Restart the phone and try again."
    }
}
