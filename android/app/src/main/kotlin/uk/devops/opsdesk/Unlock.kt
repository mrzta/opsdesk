package uk.devops.opsdesk

import android.content.Context
import android.os.Build
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Whether the app is locked. Used on the main thread only. The times are of a clock that also runs while the phone
 * sleeps and that nobody can set: SystemClock.elapsedRealtime().
 */
class UnlockGate(on: Boolean) {
    private val wanted = MutableStateFlow(on)
    private val closed = MutableStateFlow(on) // a new process is a cold start
    private var inFront = 0
    private var leftAt: Long? = null

    /** The person chose the lock. */
    val on = wanted.asStateFlow()

    /** Nothing may be shown now. */
    val locked = closed.asStateFlow()

    /** Chosen or not chosen any more; whoever does that is in the app, so it stays open now. */
    fun choose(on: Boolean) {
        wanted.value = on
        if (!on) closed.value = false
    }

    /** The app is opened anew, also when Android had kept its process for the VPN. */
    fun fresh() {
        if (wanted.value && inFront == 0) closed.value = true
    }

    /** One of the app's windows comes to the front. Has to be called before anything of it is drawn. */
    fun entered(now: Long) {
        if (inFront++ > 0) return
        val left = leftAt ?: return
        leftAt = null
        if (wanted.value && now - left !in 0 until AWAY_MS) closed.value = true
    }

    fun left(now: Long) {
        inFront = (inFront - 1).coerceAtLeast(0)
        if (inFront == 0) leftAt = now
    }

    /** Only after Android said who it is, or after the sign-in here was thrown away. */
    fun opened() {
        closed.value = false
    }

    companion object {
        const val AWAY_MS = 60_000L
    }
}

/** The one lock of the app: its screens and the widget's window share it. */
object Unlock {
    private var made: UnlockGate? = null

    fun gate(context: Context): UnlockGate =
        made ?: UnlockGate(Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && PhonePrefs(context).unlock).also { made = it }

    fun choose(context: Context, on: Boolean) {
        PhonePrefs(context).unlock = on
        gate(context).choose(on)
        WidgetVpnProvider.updateAll(context) // its button opens the app now, or does not any more
    }
}

object UnlockRules {
    /**
     * Whether a switch outside the app (Quick Settings, the widget, the menu of the icon) opens the app instead of doing it. With the lock on, nobody who
     * holds the phone for a moment takes it off the VPN: the app asks who that is. Switching on never needs asking.
     */
    fun opensApp(phone: PhoneVpn, needsPermission: Boolean, lockOn: Boolean): Boolean =
        phone.client == null || (if (phone.on) lockOn else needsPermission)

    const val NO_LOCK = "This phone has no screen lock any more, so it can't ask who you are. Use your password."
    const val TOO_MANY = "Too many tries. Wait half a minute, or lock and unlock the phone, then try again."
    private const val NO_FINGER = "No fingerprint or face is set up on this phone. Use your password."
    private const val CANT_ASK = "Android can't ask for your fingerprint or face now. Try again, or use your password."
    private const val OTHER = "Android stopped asking before it knew who you are. Try again."

    // The numbers of BiometricPrompt.BIOMETRIC_ERROR_*.
    private const val NO_ANSWER = 1
    private const val CANCELED = 5
    private const val LOCKOUT = 7
    private const val LOCKOUT_PERMANENT = 9
    private const val USER_CANCELED = 10
    private const val NO_BIOMETRICS = 11
    private const val NO_READER = 12
    private const val NO_DEVICE_CREDENTIAL = 14
    private const val NEEDS_UPDATE = 15

    /** The window was closed, by the person or because something came over it. */
    fun closed(code: Int): Boolean = code == CANCELED || code == USER_CANCELED

    /** What to say about an error of Android's window; empty when it was only closed. */
    fun said(code: Int): String = when {
        closed(code) -> ""
        code == LOCKOUT || code == LOCKOUT_PERMANENT -> TOO_MANY
        code == NO_BIOMETRICS -> NO_FINGER
        code == NO_DEVICE_CREDENTIAL -> NO_LOCK
        code == NO_ANSWER || code == NO_READER || code == NEEDS_UPDATE -> CANT_ASK
        else -> OTHER
    }

    /**
     * Whether the locked app offers the password. That signs the phone out and takes it off the VPN without knowing who asks, so it is only there
     * when Android has nothing to ask with. Waiting, closing the window and wrong tries don't open that way.
     */
    fun passwordToo(screenLock: Boolean, said: String): Boolean = !screenLock || said == NO_LOCK || said == NO_FINGER || said == CANT_ASK
}
