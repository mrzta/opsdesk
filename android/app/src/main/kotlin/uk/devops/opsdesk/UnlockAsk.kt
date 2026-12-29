package uk.devops.opsdesk

import android.app.Activity
import android.app.KeyguardManager
import android.content.Context
import android.content.pm.PackageManager
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.os.CancellationSignal
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.activity.ComponentActivity
import androidx.activity.result.contract.ActivityResultContracts
import androidx.annotation.RequiresApi
import java.security.GeneralSecurityException
import java.security.KeyPairGenerator
import java.security.ProviderException
import java.security.Signature
import java.security.spec.ECGenParameterSpec

/** What this phone has to ask with. */
object UnlockPhone {
    fun hasScreenLock(context: Context): Boolean =
        context.getSystemService(KeyguardManager::class.java)?.isDeviceSecure == true

    /** A strong fingerprint or face is set up. Android 9 only tells that there is a reader. */
    @Suppress("DEPRECATION") // the only question Android 10 answers
    fun hasFinger(context: Context): Boolean = when {
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.R ->
            context.getSystemService(BiometricManager::class.java)
                ?.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) == BiometricManager.BIOMETRIC_SUCCESS
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q ->
            context.getSystemService(BiometricManager::class.java)?.canAuthenticate() == BiometricManager.BIOMETRIC_SUCCESS
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.P ->
            hasScreenLock(context) && context.packageManager.hasSystemFeature(PackageManager.FEATURE_FINGERPRINT)
        else -> false
    }
}

/**
 * Android's own window that asks for a strong fingerprint or face, with the phone's screen lock as the other way in.
 * One question at a time. Has to be made together with its activity.
 */
class UnlockAsk(private val activity: ComponentActivity) {
    private var done: ((Boolean, String) -> Unit)? = null
    private var stop: CancellationSignal? = null

    /** Android's page for the screen lock is open (Android 9 and 10): the activity is covered, but nobody left it. */
    var outside = false
        private set

    private val page = activity.registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        outside = false
        answer(result.resultCode == Activity.RESULT_OK)
    }

    /** [done] gets true only after Android said so; else what to tell the person, or nothing when it was only closed. */
    fun ask(title: String, done: (Boolean, String) -> Unit) {
        if (this.done != null) return
        this.done = done
        if (!UnlockPhone.hasScreenLock(activity)) {
            answer(false, UnlockRules.NO_LOCK)
        } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            askBoth(title)
        } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            askOneByOne(title)
        } else {
            answer(false) // not offered there
        }
    }

    /** The activity is no longer in sight. */
    fun stopped() {
        if (outside) return
        val signal = stop
        answer(false)
        signal?.cancel()
    }

    private fun answer(ok: Boolean, text: String = "") {
        val to = done ?: return
        done = null
        stop = null
        to(ok, text)
    }

    @RequiresApi(Build.VERSION_CODES.R)
    private fun askBoth(title: String) {
        val signal = CancellationSignal()
        stop = signal
        BiometricPrompt.Builder(activity)
            .setTitle(title)
            .setAllowedAuthenticators(
                BiometricManager.Authenticators.BIOMETRIC_STRONG or BiometricManager.Authenticators.DEVICE_CREDENTIAL,
            )
            .build()
            .authenticate(signal, activity.mainExecutor, Heard(signal, null))
    }

    /**
     * Android 9 and 10 can't ask for both at once and don't say how strong a face is. A key made for this one question
     * does: only a strong fingerprint or face can use it.
     */
    @RequiresApi(Build.VERSION_CODES.P)
    private fun askOneByOne(title: String) {
        val proof = try {
            proofKey()
        } catch (_: GeneralSecurityException) {
            null // nothing set up
        } catch (_: ProviderException) {
            null
        } catch (_: IllegalStateException) {
            null
        }
        if (proof == null) {
            askScreenLock(title)
            return
        }
        val signal = CancellationSignal()
        stop = signal
        BiometricPrompt.Builder(activity)
            .setTitle(title)
            .setNegativeButton("Use screen lock", activity.mainExecutor) { _, _ -> if (stop === signal) askScreenLock(title) }
            .build()
            .authenticate(BiometricPrompt.CryptoObject(proof), signal, activity.mainExecutor, Heard(signal, title))
    }

    /** Throws when no fingerprint or face is set up: such a key can't exist then. */
    @RequiresApi(Build.VERSION_CODES.P)
    private fun proofKey(): Signature {
        val spec = KeyGenParameterSpec.Builder(PROOF, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setUserAuthenticationRequired(true) // for every use
            .setInvalidatedByBiometricEnrollment(true)
            .build()
        val pair = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore").apply { initialize(spec) }.generateKeyPair()
        return Signature.getInstance("SHA256withECDSA").apply { initSign(pair.private) }
    }

    @Suppress("DEPRECATION") // the way of Android 9 and 10
    private fun askScreenLock(title: String) {
        stop = null
        val intent = activity.getSystemService(KeyguardManager::class.java)?.createConfirmDeviceCredentialIntent(title, null)
        if (intent == null) {
            answer(false, UnlockRules.NO_LOCK)
            return
        }
        outside = true
        page.launch(intent)
    }

    /** [title] is given when a key has to prove it, and the screen lock is asked for separately. */
    @RequiresApi(Build.VERSION_CODES.P)
    private inner class Heard(private val signal: CancellationSignal, private val title: String?) :
        BiometricPrompt.AuthenticationCallback() {
        override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
            if (stop !== signal) return // an answer to an earlier question
            answer(title == null || signs(result.cryptoObject?.signature))
        }

        override fun onAuthenticationError(errorCode: Int, errString: CharSequence?) {
            if (stop !== signal) return
            if (title == null || UnlockRules.closed(errorCode)) answer(false, UnlockRules.said(errorCode)) else askScreenLock(title)
        }
    }

    private fun signs(proof: Signature?): Boolean = try {
        proof != null && proof.run {
            update(1)
            sign().isNotEmpty()
        }
    } catch (_: GeneralSecurityException) {
        false
    }

    private companion object {
        const val PROOF = "unlock-check"
    }
}
