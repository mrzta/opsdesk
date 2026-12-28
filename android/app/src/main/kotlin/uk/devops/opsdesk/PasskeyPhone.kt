package uk.devops.opsdesk

import android.app.Activity
import android.content.Context
import android.content.pm.PackageManager
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.os.CancellationSignal
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import androidx.annotation.RequiresApi
import androidx.core.content.edit
import java.io.IOException
import java.security.GeneralSecurityException
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.ProviderException
import java.security.PublicKey
import java.security.Signature
import java.security.UnrecoverableKeyException
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import kotlin.coroutines.resume
import kotlinx.coroutines.CancellableContinuation
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

/** Which passkey this phone has. One at most: the app knows one server, and the server one account. */
class PasskeyStore(context: Context) {
    private val prefs = context.getSharedPreferences("passkey", Context.MODE_PRIVATE)

    /** Null when there is none for the server at [address]. */
    fun of(address: String?): Passkey? {
        val server = prefs.getString("server", null)
        if (server == null || server != address) return null
        return Passkey(
            server,
            prefs.getString("id", null) ?: return null,
            prefs.getString("user", null) ?: return null,
            prefs.getLong("count", 0L),
            prefs.getLong("made", 0L),
        )
    }

    fun save(key: Passkey) = prefs.edit(commit = true) {
        putString("server", key.server)
        putString("id", key.id)
        putString("user", key.user)
        putLong("count", key.count)
        putLong("made", key.madeMs)
    }

    fun forget() {
        prefs.edit(commit = true) { clear() }
    }
}

/** The keys themselves. They never leave Android's key store, and every signature needs a strong fingerprint or face. */
@RequiresApi(Build.VERSION_CODES.P)
internal object PasskeyKeys {
    private const val STORE = "AndroidKeyStore"

    private fun store() = KeyStore.getInstance(STORE).apply { load(null) }

    /** Throws when no fingerprint or face is set up: such a key can't exist then. */
    fun make(context: Context, alias: String, strongBox: Boolean): PublicKey {
        if (strongBox && context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)) {
            try {
                return generate(alias, strongBox = true)
            } catch (_: ProviderException) {
                // Full, or not able to: then the phone's ordinary secure hardware.
            }
        }
        return generate(alias, strongBox = false)
    }

    private fun generate(alias: String, strongBox: Boolean): PublicKey {
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setUserAuthenticationRequired(true) // for every use, unless a time is given
            .setInvalidatedByBiometricEnrollment(true)
            .setIsStrongBoxBacked(strongBox)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) spec.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
        val maker = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, STORE)
        maker.initialize(spec.build())
        return maker.generateKeyPair().public
    }

    /** Ready for one signature, after a fingerprint or face. Null when the key is gone or no longer valid. */
    fun open(alias: String): Signature? = try {
        (store().getKey(alias, null) as? PrivateKey)?.let { key -> Signature.getInstance("SHA256withECDSA").apply { initSign(key) } }
    } catch (_: KeyPermanentlyInvalidatedException) {
        null // a fingerprint or face was added, or all were removed
    } catch (_: UnrecoverableKeyException) {
        null
    }

    /** Removes every passkey's key but that of [keep], also ones left behind when the app was ended halfway. */
    fun sweep(keep: String?) {
        val store = store()
        store.aliases().toList().filter { it.startsWith(PasskeyRules.ALIAS) && it != keep }.forEach { store.deleteEntry(it) }
    }
}

object Passkeys {
    /** This phone's passkey and its key go. What the server knows of it stays there. */
    fun forget(context: Context) {
        PasskeyStore(context).forget()
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) return
        try {
            PasskeyKeys.sweep(null)
        } catch (_: GeneralSecurityException) {
            // The key store itself fails. Without its entry the key is never used again, and the next sweep takes it.
        } catch (_: ProviderException) {
            // As above.
        } catch (_: IOException) {
            // As above.
        }
    }
}

/** The browser and the authenticator for the screens of one server. [host] is the name in [address]. */
class PasskeyDesk(
    private val activity: Activity,
    private val address: String,
    private val host: String,
    /** The page is in sight, not locked or covered, and was just touched. */
    private val mayAsk: () -> Boolean,
    private val tell: (String) -> Unit,
) {
    private val store = PasskeyStore(activity)
    private var work: Job? = null

    /** One message of the page; [reply] is called exactly once. On the main thread. */
    @RequiresApi(Build.VERSION_CODES.P)
    fun heard(raw: String, reply: (String) -> Unit) {
        val ask = PasskeyAsk.parse(raw)
        if (ask == null || work?.isActive == true || !mayAsk()) {
            reply(PasskeyReply.no(PasskeyReply.NOT_ALLOWED))
            return
        }
        ask.refusal(host)?.let {
            reply(PasskeyReply.no(it))
            return
        }
        work = activity.app.scope.launch(Dispatchers.Main) {
            var answer = PasskeyReply.no(PasskeyReply.NOT_ALLOWED)
            try {
                withTimeoutOrNull(WAIT_MS) { if (ask.make) make(ask) else use(ask) }?.let { answer = it }
            } catch (_: GeneralSecurityException) {
                tell(FAILED)
            } catch (_: ProviderException) {
                tell(FAILED)
            } catch (_: IOException) {
                tell(FAILED)
            } finally {
                reply(answer)
            }
        }
    }

    /** The app is locked, or the page goes. */
    fun cancel() {
        work?.cancel()
    }

    @RequiresApi(Build.VERSION_CODES.P)
    private suspend fun make(ask: PasskeyAsk): String {
        val old = store.of(address)
        if (old != null && old.id in ask.ids) {
            if (withContext(Dispatchers.IO) { PasskeyKeys.open(old.alias) } != null) return PasskeyReply.no(PasskeyReply.INVALID_STATE)
            Passkeys.forget(activity) // it no longer works: a new one may take its place
        }
        val new = Passkey(address, PasskeyRules.newId(), ask.user, 0L, System.currentTimeMillis())
        var kept = false
        try {
            val public = withContext(Dispatchers.IO) { generate(new.alias) }
            if (public == null) {
                tell(NO_FINGER)
                return PasskeyReply.no(PasskeyReply.NOT_ALLOWED)
            }
            val locked = withContext(Dispatchers.IO) { PasskeyKeys.open(new.alias) } ?: return PasskeyReply.no(PasskeyReply.NOT_ALLOWED)
            val signature = confirm(
                locked,
                "Make a passkey for this phone",
                "It stays on this phone and is not copied to your Google account.",
            ) ?: return PasskeyReply.no(PasskeyReply.NOT_ALLOWED)
            val client = PasskeyRules.clientData(true, ask.challenge, address)
            val auth = PasskeyRules.made(host, new.id, public)
            // The server wants no signature here. Making one proves that the key works, and that the person was asked.
            signature.update(PasskeyRules.signed(auth, client))
            if (!PasskeyRules.verifies(public, auth, client, signature.sign())) throw ProviderException()
            store.save(new)
            kept = true
            PasskeyKeys.sweep(new.alias) // an older one that the server did not name
            return PasskeyReply.made(new.id, client, auth, public)
        } finally {
            if (!kept) PasskeyKeys.sweep(store.of(address)?.alias)
        }
    }

    @RequiresApi(Build.VERSION_CODES.P)
    private fun generate(alias: String): ECPublicKey? = try {
        PasskeyKeys.make(activity, alias, strongBox = true) as? ECPublicKey
    } catch (_: GeneralSecurityException) {
        null
    } catch (_: ProviderException) {
        null
    } catch (_: IllegalStateException) { // "at least one biometric must be enrolled", on some versions
        null
    }

    @RequiresApi(Build.VERSION_CODES.P)
    private suspend fun use(ask: PasskeyAsk): String {
        val key = store.of(address)
        if (key == null || (ask.ids.isNotEmpty() && key.id !in ask.ids)) {
            tell(NONE)
            return PasskeyReply.no(PasskeyReply.NOT_ALLOWED)
        }
        val locked = withContext(Dispatchers.IO) { PasskeyKeys.open(key.alias) }
        if (locked == null) {
            Passkeys.forget(activity)
            tell(DEAD)
            return PasskeyReply.no(PasskeyReply.NOT_ALLOWED)
        }
        val signature = confirm(locked, "Use your passkey", "") ?: return PasskeyReply.no(PasskeyReply.NOT_ALLOWED)
        // Saved before it is sent: the server never accepts the same count twice.
        val count = key.count + 1
        store.save(key.copy(count = count))
        val client = PasskeyRules.clientData(false, ask.challenge, address)
        val auth = PasskeyRules.used(host, count)
        signature.update(PasskeyRules.signed(auth, client))
        return PasskeyReply.used(key, client, auth, signature.sign())
    }

    /** Android's own window. The key can sign once after it, and only after it. Null when the person did not. */
    @RequiresApi(Build.VERSION_CODES.P)
    private suspend fun confirm(locked: Signature, title: String, note: String): Signature? = suspendCancellableCoroutine { go ->
        val stop = CancellationSignal()
        go.invokeOnCancellation { stop.cancel() }
        val window = BiometricPrompt.Builder(activity)
            .setTitle(title)
            .setSubtitle(host)
            .setNegativeButton("Cancel", activity.mainExecutor) { _, _ -> go.answer(null) }
        if (note.isNotEmpty()) window.setDescription(note)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            window.setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
        }
        window.build().authenticate(
            BiometricPrompt.CryptoObject(locked),
            stop,
            activity.mainExecutor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) =
                    go.answer(result.cryptoObject?.signature)

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence?) {
                    val said = UnlockRules.said(errorCode)
                    if (go.isActive && said.isNotEmpty()) tell(said)
                    go.answer(null)
                }
            },
        )
    }

    private fun CancellableContinuation<Signature?>.answer(signature: Signature?) {
        if (isActive) resume(signature)
    }

    private companion object {
        const val WAIT_MS = 60_000L
        const val NO_FINGER = "Set up a fingerprint or face in Android's settings first. Then this phone can have a passkey."
        const val NONE = "This phone has no passkey for this server. Use your password. You can add one in Settings, under Signing in."
        const val DEAD = "The fingerprints or faces on this phone have changed, so its passkey no longer works and was removed here. " +
            "Use your password. Then, in Settings under Signing in, remove the old passkey and add a new one."
        const val FAILED = "This phone's key store did not work just now. Use your password."
    }
}
